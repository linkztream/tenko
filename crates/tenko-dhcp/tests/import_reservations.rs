//! What the preview of an import says about DHCP reservations (IPAM-11, DHCP-01), against
//! what the import then does, through the real components: files through the import service
//! and its job, the configuration image that the `dhcp` role builds from the rows, and the
//! lookup that its engines ask. Documentation addresses (RFC 5737, RFC 3849) and MAC
//! addresses (RFC 7042).
//!
//! One rule holds for every scenario of `import_reservations.txt`: an address whose device
//! no longer gets it after the import has an entry `import.reservation.changed`, a row whose
//! device does not get the address has an entry `import.reservation.not_as_file`, and no
//! other address has either.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;
use tenko_core::{
    AddressId, AuthStrength, HostId, ImportId, InterfaceId, MacAddr, ObjectRef, PrefixId,
    Principal, RequestCtx, SessionId, UserId, VrfId,
    codec::KeyCodec,
    dhcp::{DdnsPolicy, lease::ClientKey, tables::SCOPES},
    ipam::{Address, AssignmentMode, Host, Interface, Stamp},
    net::Duid,
    principal::AllowAll,
    serde_util::{HexBytes, from_hex},
    table::TableDef,
    testing::{TempDir, wait_until_async},
};
use tenko_dhcp::{
    config::{image, load},
    image::ConfigImage,
};
use tenko_ipam::{
    IpamCommand, IpamService, PlanOptions,
    import::{
        ApplyRequest, CredentialGate, ImportConfig, ImportPreview, ImportService, Upload,
        mapping::ConflictPolicy,
    },
    reserve::WINDOWS_KEY_FORMAT,
    scope::{ScopeGuard, ScopeIndex},
    tables::{ADDRESSES, HOSTS, INTERFACES},
};
use tenko_jobs::{EngineConfig, JobEngine, JobState, RunnerHandle};
use tenko_store::{
    KeyRange, MemStore, ReadConsistency, ReadView, ReadViewExt, Store, WriteBatch,
    format::{StoredFormat, stage_stored},
};

const CHANGED: &str = "import.reservation.changed";
const CONFLICT_KEPT: &str = "import.conflict.kept";
const NOT_AS_FILE: &str = "import.reservation.not_as_file";

/// A file: its name and its text.
type File = (String, String);

/// An IPv4 and an IPv6 network, each with a scope, and the import service.
struct World {
    store: Arc<dyn Store>,
    ipam: Arc<IpamService>,
    engine: JobEngine,
    imports: Arc<ImportService>,
    person: RequestCtx,
    networks: Vec<PrefixId>,
    _runner: RunnerHandle,
    _staging: TempDir,
}

/// A device, by what it sends in one family.
#[derive(Debug, Clone, Default, PartialEq)]
struct Device {
    mac: Option<MacAddr>,
    client_id: Option<HexBytes>,
    duid: Option<Duid>,
}

/// What the store and the image of the `dhcp` role say at one moment, of the two networks.
struct State {
    image: ConfigImage,
    /// The device of each reservation of the image.
    devices: BTreeMap<IpAddr, Device>,
    /// The addresses on a reserved host.
    reserved: BTreeSet<IpAddr>,
    interfaces: BTreeMap<InterfaceId, Interface>,
}

impl World {
    async fn new(max_chunk_commands: usize, scopes_on: bool) -> Self {
        let store: Arc<dyn Store> = Arc::new(MemStore::default());
        let person = RequestCtx::new(Principal::User {
            id: UserId::generate(),
            session: SessionId::generate(),
            strength: AuthStrength::Passkey,
            delegation: None,
        });
        let ipam = IpamService::with_direct_jobs(Arc::clone(&store)).expect("ipam");
        ipam.set_scope_guard(ScopeGuard::new(
            Arc::new(AllowAll),
            Arc::new(ScopeIndex::new()),
        ));
        // Windows' key is stored from its data format on.
        let mut batch = WriteBatch::for_request(&person);
        let format = StoredFormat {
            version: WINDOWS_KEY_FORMAT,
            written_by: String::new(),
        };
        stage_stored(&mut batch, None, &format).expect("the format");
        store.propose(batch).await.expect("the format");
        let engine = JobEngine::new(Arc::clone(&store), EngineConfig::default());
        let staging = TempDir::new("import-reservations");
        let config = ImportConfig {
            staging_dir: staging.path().to_owned(),
            max_chunk_commands,
            ..ImportConfig::default()
        };
        let imports =
            ImportService::new(Arc::clone(&ipam), engine.clone(), None, config).expect("imports");
        let runner = engine.start().expect("runner");
        let mut world = Self {
            store,
            ipam,
            engine,
            imports,
            person,
            networks: Vec::new(),
            _runner: runner,
            _staging: staging,
        };
        for cidr in ["192.0.2.0/24", "2001:db8::/64"] {
            let network = world.network(cidr, None, scopes_on).await;
            world.networks.push(network);
        }
        world
    }

    /// A network with a scope.
    async fn network(&self, cidr: &str, vrf: Option<VrfId>, scope_on: bool) -> PrefixId {
        let prefix = PrefixId::generate();
        self.execute(json!([
            { "op": "create_prefix", "args": { "id": prefix, "cidr": cidr, "vrf": vrf } }
        ]))
        .await;
        let person = &self.person;
        let stamp = Stamp::new(person.now, person.principal.clone());
        let scope = json!({ "prefix": prefix, "enabled": scope_on, "ddns": DdnsPolicy::default(), "created": stamp, "updated": stamp });
        let scope = serde_json::from_value(scope).expect("a scope");
        let mut batch = WriteBatch::for_request(person);
        batch.put_typed(&SCOPES, &prefix, &scope).expect("a row");
        self.store.propose(batch).await.expect("the scope");
        prefix
    }

    async fn execute(&self, commands: serde_json::Value) {
        let commands: Vec<IpamCommand> = serde_json::from_value(commands).expect("commands");
        (self.ipam)
            .execute(&commands, &self.person, &PlanOptions::default())
            .await
            .expect("the commands");
    }

    /// Uploads the files and sets the policy; the import and its preview.
    async fn preview(&self, files: &[File], conflict: ConflictPolicy) -> (ImportId, ImportPreview) {
        let uploads = (files.iter())
            .map(|(name, text)| Upload {
                name: name.clone(),
                bytes: text.clone().into_bytes(),
            })
            .collect();
        let (cx, gate) = (&self.person, CredentialGate::Allowed);
        let view = self.imports.upload(cx, uploads).await.expect("upload");
        let mut mapping = view.mapping;
        mapping.options.conflict = conflict;
        (self.imports.set_mapping(cx, view.id, mapping).await).expect("mapping");
        let preview = (self.imports.preview(cx, view.id, None, &gate).await).expect("preview");
        (view.id, preview)
    }

    /// Previews the files and applies them; the preview.
    async fn import(&self, files: &[File], conflict: ConflictPolicy) -> ImportPreview {
        let (id, preview) = self.preview(files, conflict).await;
        assert!(preview.can_apply, "{preview:?}");
        let (cx, gate) = (&self.person, CredentialGate::Allowed);
        let job = (self.imports)
            .apply(cx, id, &ApplyRequest::default(), &gate)
            .await
            .expect("apply");
        let job = wait_until_async("the import job to finish", async || {
            let job = self.engine.job(job).await.expect("job");
            job.state.is_terminal().then_some(job)
        })
        .await;
        assert_eq!(job.state, JobState::Succeeded, "{job:?}");
        preview
    }

    /// The state, after an import of `rows` that found `stored`.
    async fn state(&self, stored: Option<&State>, rows: &[Row]) -> State {
        let view = (self.store.read(ReadConsistency::Local).await).expect("view");
        let mut data = load::data(view.as_ref(), false).expect("data");
        // A scope that is switched off has the reservations that it gives once it is on.
        for scope in data.scopes.values_mut() {
            scope.enabled = true;
        }
        let image = image::build(&data).image;
        let hosts: BTreeMap<HostId, Host> = all(view.as_ref(), &HOSTS);
        let interfaces: BTreeMap<InterfaceId, Interface> = all(view.as_ref(), &INTERFACES);
        let addresses: BTreeMap<AddressId, Address> = all(view.as_ref(), &ADDRESSES);
        let reserved = (addresses.into_values())
            .filter(|address| self.networks.contains(&address.prefix))
            .filter(|address| {
                let host = (address.interface).map(|on| &hosts[&interfaces[&on].host]);
                host.is_some_and(|host| host.mode == AssignmentMode::Reserved)
            })
            .map(|address| address.ip)
            .collect();
        let v4 = (image.reservations().iter()).map(|held| (IpAddr::V4(held.addr), held.interface));
        let v6 =
            (image.v6().reservations().iter()).map(|held| (IpAddr::V6(held.addr), held.interface));
        let devices = (v4.chain(v6))
            .map(|(ip, on)| {
                let mut device = Device::on(&interfaces[&on], ip);
                // An identifier and a MAC address are of one device when they stood together
                // before, or stand together in a row.
                let was = stored.and_then(|stored| stored.interfaces.get(&on));
                let stood = was.is_some_and(|was| Device::on(was, ip) == device);
                let stand = rows.iter().any(|row| row.device.in_family(ip) == device);
                if stored.is_some() && device.identifies() && !stood && !stand {
                    device.mac = None;
                }
                (ip, device)
            })
            .collect();
        State {
            image,
            devices,
            reserved,
            interfaces,
        }
    }
}

fn all<K: KeyCodec + Ord, V: Serialize + DeserializeOwned>(
    view: &dyn ReadView,
    table: &TableDef<K, V>,
) -> BTreeMap<K, V> {
    let rows = view.scan_typed(table, KeyRange::all(), usize::MAX, false);
    (rows.expect("rows").into_iter())
        .map(|(key, row, _)| (key, row))
        .collect()
}

impl Device {
    fn new(mac: Option<MacAddr>, client_id: Option<HexBytes>, duid: Option<Duid>) -> Self {
        Self {
            mac,
            client_id,
            duid,
        }
    }

    /// The device of an interface, in the family of `ip`. Windows' key is a MAC address here.
    fn on(interface: &Interface, ip: IpAddr) -> Self {
        let on = interface.clone();
        let key = on.windows_key.filter(|_| ip.is_ipv4());
        let mac = (on.mac).or(key.map(|key| MacAddr::new(key.0.try_into().expect("six octets"))));
        Self::new(mac, on.client_id, on.duid).in_family(ip)
    }

    /// What it sends in the family of `ip`. Beside a client identifier alone stands the MAC
    /// address of the DUID.
    fn in_family(&self, ip: IpAddr) -> Self {
        let mut device = self.clone();
        if ip.is_ipv4() {
            let duid = device.duid.take().filter(|_| device.client_id.is_some());
            let macs = Self::new(None, None, duid).macs();
            device.mac = (device.mac).or(macs.first().map(|mac| MacAddr::new(*mac)));
        } else {
            device.client_id = None;
        }
        device
    }

    fn identifier(&self) -> (Option<&HexBytes>, Option<&Duid>) {
        (self.client_id.as_ref(), self.duid.as_ref())
    }

    fn identifies(&self) -> bool {
        self.identifier() != (None, None)
    }

    /// The MAC addresses that it is known by, also the one in its identifier: a type octet
    /// and the address, or a DUID of type LL or LLT (RFC 8415 section 11).
    fn macs(&self) -> BTreeSet<[u8; 6]> {
        let in_id = |id: &[u8], at: usize| <[u8; 6]>::try_from(id.get(at..)?).ok();
        let client_id = self.client_id.as_ref().and_then(|id| in_id(&id.0, 1));
        let duid = (self.duid.as_ref()).and_then(|duid| match duid.as_bytes() {
            id @ [0, 3, 0, 1, ..] => in_id(id, 4),
            id @ [0, 1, 0, 1, ..] => in_id(id, 8),
            _ => None,
        });
        let mac = self.mac.map(MacAddr::octets);
        (mac.into_iter().chain(client_id).chain(duid)).collect()
    }
}

impl State {
    /// The address that a device gets in the network of `ip`.
    fn address_of(&self, device: &Device, ip: IpAddr) -> Option<IpAddr> {
        if ip.is_ipv4() {
            let scope = self.image.select(Ipv4Addr::new(192, 0, 2, 1))?;
            let chaddr = device.mac.map_or(Vec::new(), |mac| mac.octets().to_vec());
            let key = |client_id: Option<&HexBytes>| ClientKey {
                htype: 1,
                chaddr: HexBytes(chaddr.clone()),
                client_id: client_id.cloned(),
            };
            let identity = key(device.client_id.as_ref()).identity();
            (self.image)
                .client_reservation(scope, &identity, &key(None).identity())
                .map(|held| IpAddr::V4(held.addr))
        } else {
            let v6 = self.image.v6();
            let scope = v6.select(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))?;
            let duid = device.duid.as_ref().map_or(&[][..], Duid::as_bytes);
            v6.client_reservation(scope, duid, device.mac.map(MacAddr::octets))
                .map(|held| IpAddr::V6(held.addr))
        }
    }

    /// Whether the device gets the address. One that is known by its MAC address alone sends
    /// the identifier that a reservation of the network has beside that address; without one
    /// it sends none, or the client identifier that Windows makes of the address.
    fn gives(&self, ip: IpAddr, device: &Device) -> bool {
        let macs = device.macs();
        let beside = (self.devices.iter())
            .filter(|(at, _)| at.is_ipv4() == ip.is_ipv4())
            .map(|(_, other)| other.clone())
            .filter(|other| other.identifies() && !macs.is_disjoint(&other.macs()));
        let mut sends: Vec<Device> = if device.identifies() {
            vec![device.clone()]
        } else {
            beside.collect()
        };
        if sends.is_empty() {
            sends.push(Device::default());
            sends.extend(macs.iter().map(|mac| {
                let from_windows = HexBytes([&[1], &mac[..]].concat());
                Device::new(None, Some(from_windows), None).in_family(ip)
            }));
        }
        sends.into_iter().any(|sent| {
            // Of a DHCPv6 client that sends a DUID the server knows the MAC address in it and no
            // other: no relay here sends option 79 (RFC 6939).
            let in_duid = Device::new(None, None, sent.duid.clone()).macs();
            let macs = if sent.duid.is_some() { &in_duid } else { &macs };
            let cards = macs.iter().map(|mac| Some(MacAddr::new(*mac)));
            (cards.chain([None]))
                .map(|mac| Device {
                    mac,
                    ..sent.clone()
                })
                .any(|way| self.address_of(&way, ip) == Some(ip))
        })
    }
}

/// The reserved addresses whose device no longer gets them.
fn changed(before: &State, after: &State) -> BTreeSet<IpAddr> {
    (before.devices.iter())
        .filter(|(ip, device)| before.gives(**ip, device) && !after.gives(**ip, device))
        .map(|(ip, _)| *ip)
        .collect()
}

/// The addresses on reserved hosts that rows give a device that does not get them. A row that
/// retires the address gives it to nobody.
fn not_as_file(rows: &[Row], after: &State) -> BTreeSet<IpAddr> {
    (rows.iter().filter(|row| !row.elsewhere))
        .flat_map(|row| {
            row.addresses
                .iter()
                .map(|ip| (*ip, row.device.in_family(*ip)))
        })
        .filter(|(ip, device)| *device != Device::default() && after.reserved.contains(ip))
        .filter(|(ip, device)| !after.gives(*ip, device))
        .map(|(ip, _)| ip)
        .collect()
}

/// What a row of a file says of a device.
struct Row {
    addresses: Vec<IpAddr>,
    device: Device,
    /// Another VRF, or an address that the row retires.
    elsewhere: bool,
}

fn rows(files: &[File]) -> Vec<Row> {
    let mut out = Vec::new();
    for (_, text) in files {
        let mut lines = text.lines();
        let header = lines.next().expect("a header").to_lowercase();
        for line in lines {
            let cells = header.split(',').zip(line.split(','));
            let row: BTreeMap<&str, &str> = cells.filter(|(_, value)| !value.is_empty()).collect();
            let device = |mac: Option<&&str>, client_id: Option<&&str>, duid: Option<&&str>| {
                let bytes = |hex: &&str| from_hex(hex).expect("hexadecimal digits");
                Device::new(
                    mac.map(|mac| MacAddr::new(bytes(mac).try_into().expect("six octets"))),
                    client_id.map(|id| HexBytes(bytes(id))),
                    duid.map(|duid| Duid::new(bytes(duid)).expect("a DUID")),
                )
            };
            // A list of hosts: `name=mac=duid`.
            for interface in row
                .get("interfaces")
                .iter()
                .flat_map(|cell| cell.split(';'))
            {
                let values: Vec<&str> = interface.split('=').collect();
                let value = |n: usize| values.get(n).filter(|value| !value.is_empty());
                out.push(Row {
                    addresses: Vec::new(),
                    device: device(value(1), None, value(2)),
                    elsewhere: true,
                });
            }
            out.push(Row {
                addresses: (["address", "nic1", "nic2"].iter())
                    .filter_map(|column| row.get(column)?.parse().ok())
                    .collect(),
                device: device(row.get("mac"), row.get("client_id"), row.get("duid")),
                elsewhere: row.get("vrf").is_some_and(|vrf| *vrf != "default")
                    || row.get("status") == Some(&"deprecated"),
            });
        }
    }
    out
}

/// The addresses in the default VRF that entries of `code` name, each the first address of
/// its entry.
fn named(preview: &ImportPreview, code: &str) -> BTreeSet<IpAddr> {
    (preview.loss.iter().flat_map(|sheet| &sheet.entries))
        .filter(|entry| entry.code == code && !entry.detail.contains(" in VRF "))
        .map(|entry| {
            (entry.detail.split(' ').find_map(|word| word.parse().ok()))
                .unwrap_or_else(|| panic!("no address in `{}`", entry.detail))
        })
        .collect()
}

/// A scenario's title and its imports. The text separates imports by `---`; a line of an
/// import is one file, its name and its lines separated by ` | `, or `conflict skip`.
fn scenarios() -> Vec<(&'static str, Vec<Vec<&'static str>>)> {
    (include_str!("import_reservations.txt").split("## ").skip(1))
        .map(|scenario| {
            let mut lines = (scenario.lines().map(str::trim)).filter(|line| !line.is_empty());
            let title = lines.next().expect("a title");
            let steps: Vec<_> = lines.collect();
            let steps = steps.split(|line| *line == "---").map(<[_]>::to_vec);
            (title, steps.collect())
        })
        .collect()
}

fn file(line: &str) -> File {
    let (name, text) = line.split_once(' ').expect("a file");
    let text = (text.replace(" | ", "\n"))
        .replace("{A}", "00:00:5e:00:53:0a")
        .replace("{B}", "00:00:5e:00:53:0b")
        .replace("{DA}", "0003000100005e00530a")
        .replace("{DB}", "0003000100005e00530b");
    (name.to_owned(), format!("{}\n", text.trim_end()))
}

/// Imports the files and holds the preview against the rule; what broke it, and the preview.
async fn check(world: &World, files: &[File], conflict: ConflictPolicy) -> (String, ImportPreview) {
    let rows = rows(files);
    let before = world.state(None, &[]).await;
    let preview = world.import(files, conflict).await;
    let after = world.state(Some(&before), &rows).await;
    let mut wrong = String::new();
    for (code, expected) in [
        (CHANGED, changed(&before, &after)),
        (NOT_AS_FILE, not_as_file(&rows, &after)),
    ] {
        let said = named(&preview, code);
        if said != expected {
            writeln!(wrong, "  {code} names {said:?}, expected {expected:?}").expect("text");
        }
    }
    (wrong, preview)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_preview_names_every_reservation_that_ends_or_is_not_as_the_file_says() {
    let mut wrong = String::new();
    // One chunk, and one command for each chunk.
    for max_chunk_commands in [4_000, 1] {
        for (title, steps) in scenarios() {
            let world = World::new(max_chunk_commands, true).await;
            for (step, lines) in steps.iter().enumerate() {
                let skip = lines.contains(&"conflict skip");
                let conflict = if skip {
                    ConflictPolicy::Skip
                } else {
                    ConflictPolicy::Update
                };
                let files = lines.iter().filter(|line| !line.starts_with("conflict "));
                let files: Vec<File> = files.map(|line| file(line)).collect();
                let (broke, _) = check(&world, &files, conflict).await;
                if !broke.is_empty() {
                    let step = step + 1;
                    write!(
                        wrong,
                        "{title}, import {step}, {max_chunk_commands} commands a chunk:\n{broke}"
                    )
                    .expect("text");
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
}

/// Two thousand devices get the DUID of the MAC address that they are known by, and one of
/// them is another device: that one is told. Then all move to interfaces without a client.
#[tokio::test(flavor = "multi_thread")]
async fn every_reservation_of_a_long_list_is_named() {
    let world = World::new(4_000, true).await;
    let mut stored = "address,interface,mode,host,mac\n".to_owned();
    let mut known = "address,interface,host,mac,duid\n".to_owned();
    let mut bare = "address,host\n".to_owned();
    for n in 1..=2_000 {
        writeln!(
            stored,
            "2001:db8::{n:x},eth0,reserved,host{n},02005e10{n:04x}"
        )
        .expect("text");
        let mac = format!("02005e1{}{n:04x}", u8::from(n == 1_000));
        writeln!(known, "2001:db8::{n:x},eth0,host{n},{mac},00030001{mac}").expect("text");
        writeln!(bare, "2001:db8::{n:x},host{n}").expect("text");
    }
    for (text, ended) in [(stored, 0), (known, 1), (bare, 2_000)] {
        let files = [("list.csv".to_owned(), text)];
        let (broke, preview) = check(&world, &files, ConflictPolicy::Update).await;
        assert!(broke.is_empty(), "{broke}");
        assert_eq!(named(&preview, CHANGED).len(), ended);
    }
}

/// The text of each entry about reservations, with its row.
async fn told(world: &World, lines: &str) -> Vec<String> {
    let files: Vec<File> = lines.lines().map(|line| file(line.trim())).collect();
    let preview = world.import(&files, ConflictPolicy::Update).await;
    (preview.loss.iter().flat_map(|sheet| &sheet.entries))
        .filter(|entry| entry.code.starts_with("import.reservation."))
        .map(|entry| match entry.row {
            Some(row) => format!("row {row}: {}", entry.detail),
            None => entry.detail.clone(),
        })
        .collect()
}

/// What a person reads: who has the address now, who gets it, and why nobody gets it. The
/// scopes are switched off, which changes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn an_entry_says_who_has_the_address_and_who_gets_it() {
    let world = World::new(4_000, false).await;
    let blue = VrfId::generate();
    world
        .execute(json!([{ "op": "create_vrf", "args": { "id": blue, "name": "blue" } }]))
        .await;
    world.network("192.0.2.0/24", Some(blue), false).await;
    let stored = "a.csv address,interface,mode,host,mac,client_id,vrf \
        | 192.0.2.10,eth0,reserved,nas,{A},, | 192.0.2.11,eth0,reserved,pc,,01aa, \
        | 192.0.2.12,eth0,reserved,tv,{B},, | 192.0.2.13,eth0,reserved,cam,,01cc, \
        | 2001:db8::14,eth0,reserved,hub,{A},, | 192.0.2.15,eth0,reserved,lamp,{A},,blue";
    assert_eq!(told(&world, stored).await, [""; 0]);
    let changes = "b.csv address,interface,host,mac,duid,client_id,status,vrf \
        | 192.0.2.10,eth0,pc,,,,, | 192.0.2.11,eth0,pc,{B},,,, | 192.0.2.12,eth0,tv,,,,deprecated, \
        | 192.0.2.13,eth0,box,,,,, | 2001:db8::14,eth1,hub,,,,, | 192.0.2.15,eth0,lamp,{B},,,,blue";
    assert_eq!(
        told(&world, changes).await,
        [
            "192.0.2.10 is reserved for MAC address 00:00:5e:00:53:0a (host nas); after the import it \
             is reserved for client identifier 01aa (host pc)",
            "192.0.2.11 is reserved for client identifier 01aa (host pc); after the import it is \
             reserved for nobody, because client identifier 01aa (host pc) gets 192.0.2.10 in the same \
             network",
            "192.0.2.12 is reserved for MAC address 00:00:5e:00:53:0b (host tv); after the import it \
             is reserved for nobody, because the DHCP server gives out no address of status \
             `deprecated`",
            "192.0.2.13 is reserved for client identifier 01cc (host cam); after the import it is \
             reserved for nobody, because the mode of host box is not `reserved`",
            "2001:db8::14 is reserved for MAC address 00:00:5e:00:53:0a (host hub); after the import \
             it is reserved for nobody, because its interface on host hub has no MAC address or other \
             identity for DHCP",
            "192.0.2.15 in VRF blue is reserved for MAC address 00:00:5e:00:53:0a (host lamp); after \
             the import it is reserved for MAC address 00:00:5e:00:53:0b (host lamp)",
            "row 3: 192.0.2.11 is for MAC address 00:00:5e:00:53:0b in the file; after the import it is \
             reserved for nobody, because client identifier 01aa (host pc) gets 192.0.2.10 in the same \
             network",
        ]
    );
}

/// A device that a takeover from Windows left by its key is the same device by its MAC address
/// and by the client identifier that it sends, and the key goes before the MAC address: what the
/// second host had for it was given to nobody. A client identifier with the key goes before both.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_known_by_windows_key_is_the_same_device() {
    let second = "192.0.2.12 is for MAC address 00:00:5e:00:53:0a in the file; after the import it is \
         reserved for nobody, because MAC address 00:00:5e:00:53:0a (host tv) gets 192.0.2.10 in the \
         same network";
    let moved = "192.0.2.10 is reserved for MAC address 00:00:5e:00:53:0a (host imported); after the \
         import it is reserved for nobody, because MAC address 00:00:5e:00:53:0a (host imported) gets \
         192.0.2.12 in the same network";
    for (row, entries) in [
        ("192.0.2.10,eth0,reserved,imported,{A},", vec![]),
        ("192.0.2.10,eth0,reserved,imported,,0100005e00530a", vec![]),
        ("192.0.2.11,eth0,reserved,pc,{B},", vec![]),
        ("192.0.2.12,eth0,reserved,tv,{A},", vec![second]),
        ("192.0.2.12,eth0,reserved,tv,,0100005e00530a", vec![moved]),
    ] {
        let world = World::new(4_000, true).await;
        // The first host is the older one, by its identifier.
        let host = |name: &str, id, key: &str, value| json!({ "op": "create_host", "args": { "id": HostId::generate(), "name": name, "mode": "reserved", "interfaces": [{ "id": id, "name": "eth0", key: value }] } });
        let address =
            |ip, on| json!({ "op": "create_address", "args": { "ip": ip, "interface": on } });
        let (imported, pc) = (InterfaceId::generate(), InterfaceId::generate());
        world
            .execute(json!([
                host("imported", imported, "windows_key", "00005e00530a"),
                host("pc", pc, "mac", "00:00:5e:00:53:0a"),
                address("192.0.2.10", imported),
                address("192.0.2.11", pc),
            ]))
            .await;
        let files = [file(&format!(
            "a.csv address,interface,mode,host,mac,client_id | {row}"
        ))];
        let (broke, preview) = check(&world, &files, ConflictPolicy::Update).await;
        assert!(broke.is_empty(), "{row}: {broke}");
        let said: Vec<_> = (preview.loss.iter().flat_map(|sheet| &sheet.entries))
            .map(|entry| entry.detail.as_str())
            .collect();
        assert_eq!(said, entries, "{row}");
    }
}

/// The list of a move's evening: `address,mode,host,mac,client_id` of each device, on `eth0`.
fn pins(lines: &[&str]) -> [File; 1] {
    let rows = lines.iter().map(|line| line.replacen(',', ",eth0,", 1));
    let header = "pins.csv address,interface,mode,host,mac,client_id".to_owned();
    let lines: Vec<String> = [header].into_iter().chain(rows).collect();
    [file(&lines.join(" | "))]
}

/// The codes of the loss report by the row that they name.
fn codes_by_row(preview: &ImportPreview) -> BTreeMap<Option<u32>, BTreeSet<&str>> {
    let mut out = BTreeMap::<_, BTreeSet<_>>::new();
    for entry in preview.loss.iter().flat_map(|sheet| &sheet.entries) {
        out.entry(entry.row).or_default().insert(&*entry.code);
    }
    out
}

/// A pin of an earlier evening is in the way of tonight's list: its address has another device
/// now, or its device another address. With the pin deleted the same list goes in, and the
/// network has the reservation of the list and no other.
#[tokio::test(flavor = "multi_thread")]
async fn a_list_gives_its_device_the_address_once_the_old_pin_is_deleted() {
    let both = BTreeSet::from([CONFLICT_KEPT, NOT_AS_FILE]);
    for (old, new, said) in [
        ("{A},", "10,{B},", &both),
        ("{A},", "10,,00112233", &both),
        (",00112233", "10,{A},", &both),
        (",00112233", "10,,01bb", &both),
        ("{A},", "11,{A},", &BTreeSet::from([NOT_AS_FILE])),
        (",00112233", "11,,00112233", &BTreeSet::from([NOT_AS_FILE])),
    ] {
        let world = World::new(4_000, false).await;
        let old_pin = "pin-192-0-2-10";
        let old_list = pins(&[&format!("192.0.2.10,reserved,{old_pin},{old}")]);
        world.import(&old_list, ConflictPolicy::Fail).await;
        let (octet, device) = new.split_once(',').expect("a device");
        let list = pins(&[&format!(
            "192.0.2.{octet},reserved,pin-192-0-2-{octet},{device}"
        )]);
        let (_, preview) = world.preview(&list, ConflictPolicy::Fail).await;
        let named = BTreeMap::from([(Some(2), said.clone())]);
        assert_eq!(codes_by_row(&preview), named, "{old} {new}");

        let view = (world.store.read(ReadConsistency::Local).await).expect("view");
        let hosts = view.scan_typed(&HOSTS, KeyRange::all(), usize::MAX, false);
        let (id, _, revision) = (hosts.expect("hosts").into_iter())
            .find(|(_, host, _)| host.name.as_str() == old_pin)
            .expect("the old pin");
        world
            .execute(json!([{ "op": "delete", "args": { "object": ObjectRef::from(id), "expected": revision, "cascade": true } }]))
            .await;
        let preview = world.import(&list, ConflictPolicy::Fail).await;
        assert_eq!(codes_by_row(&preview), BTreeMap::new(), "{old} {new}");

        let state = world.state(None, &[]).await;
        let row = rows(&list).remove(0);
        let ip = row.addresses[0];
        assert!(state.gives(ip, &row.device), "{old} {new}");
        assert_eq!(state.devices, BTreeMap::from([(ip, row.device)]));
    }
}

/// Under `conflict: fail` the preview names each row that differs from the store, and no other,
/// but for a host with both a MAC address and a client identifier, where the list has the MAC
/// address alone: the preview takes the two for one device, and the server gives that MAC address
/// nothing.
/// A row whose device a reserved host already has there is told from one that is another device
/// by [`NOT_AS_FILE`]. Only a reserved host has that entry: another one gives nobody the address.
#[tokio::test(flavor = "multi_thread")]
async fn a_preview_that_refuses_a_difference_names_every_row_that_differs() {
    let (kept, both) = (&[CONFLICT_KEPT][..], &[CONFLICT_KEPT, NOT_AS_FILE][..]);
    // `#` is the number of the case: no two cases have a device in common.
    let cases = [
        // The pin of the address: as the list says, and with another device or mode.
        ("reserved,pin,00005e00530#,", "00005e00530#,", &[][..]),
        ("reserved,pin,00005e00530#,", "00005e00531#,", both),
        ("reserved,pin,,01aa0#", ",01bb0#", both),
        ("reserved,pin,,01aa0#", "00005e00530#,", both),
        ("dynamic,pin,00005e00530#,", "00005e00530#,", kept),
        // Another host has the address: a reserved one with the device of the list, and with
        // another device; one that is not reserved, with either; and none.
        ("reserved,nas#,00005e00530#,", "00005e00530#,", kept),
        ("reserved,nas#,,0011220#", ",0011220#", kept),
        ("reserved,nas#,00005e00530#,", ",0100005e00530#", kept),
        ("reserved,nas#,00005e00530#,", "00005e00531#,", both),
        ("reserved,nas#,,01aa0#", ",01bb0#", both),
        ("static,nas#,00005e00530#,", "00005e00530#,", kept),
        ("static,nas#,00005e00530#,", "00005e00531#,", kept),
        (",,,", "00005e00530#,", kept),
        // Tenko does not have the address.
        ("", "00005e00530#,", &[][..]),
        // Both identities: not named as another device.
        (
            "reserved,pin,00005e00530#,0011220#",
            "00005e00530#,",
            &[][..],
        ),
        ("reserved,nas#,00005e00530#,0011220#", "00005e00530#,", kept),
    ];
    let world = World::new(4_000, false).await;
    let (mut stored, mut list, mut expected) = (Vec::new(), Vec::new(), BTreeMap::new());
    for (n, (before, device, codes)) in (1..).zip(cases) {
        let own = |text: String| {
            (text
                .replace("0#", &format!("{n:02x}"))
                .replace('#', &format!("{n:x}")))
            .replace(",pin,", &format!(",pin-192-0-2-{n},"))
        };
        if !before.is_empty() {
            stored.push(own(format!("192.0.2.{n},{before}")));
        }
        list.push(own(format!("192.0.2.{n},reserved,pin,{device}")));
        if !codes.is_empty() {
            let row = u32::try_from(n + 1).expect("a row");
            expected.insert(Some(row), codes.iter().copied().collect());
        }
    }
    let lines = |of: &[String]| pins(&of.iter().map(String::as_str).collect::<Vec<_>>());
    world.import(&lines(&stored), ConflictPolicy::Fail).await;
    let (_, preview) = world.preview(&lines(&list), ConflictPolicy::Fail).await;
    assert_eq!(codes_by_row(&preview), expected, "{list:#?}");
    assert_eq!(preview.blockers, [CONFLICT_KEPT]);
}

/// One difference refuses the whole list: the row that is new is not written either.
#[tokio::test(flavor = "multi_thread")]
async fn an_import_that_refuses_a_difference_writes_nothing() {
    let world = World::new(4_000, false).await;
    let old = "192.0.2.10,reserved,pin-192-0-2-10,{A},";
    world.import(&pins(&[old]), ConflictPolicy::Fail).await;
    let list = pins(&[
        "192.0.2.10,reserved,pin-192-0-2-10,{B},",
        "192.0.2.11,reserved,pin-192-0-2-11,,00112233",
    ]);
    let (id, preview) = world.preview(&list, ConflictPolicy::Fail).await;
    assert!(!preview.can_apply);
    let revision = async || {
        let view = (world.store.read(ReadConsistency::Local).await).expect("view");
        view.revision()
    };
    let before = revision().await;
    let (request, gate) = (ApplyRequest::default(), CredentialGate::Allowed);
    let applied = world.imports.apply(&world.person, id, &request, &gate);
    let refused = applied.await.expect_err("a refusal").coded().clone();
    assert_eq!(
        (&*refused.code, refused.params["codes"].as_str()),
        ("import.plan.blocked", CONFLICT_KEPT)
    );
    assert_eq!(revision().await, before);
}
