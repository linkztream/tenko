# Upgrades

This document specifies how a Tenko DDI installation moves from one version to the next:
the format version of the data directory and its migrations (OPS-23), the rule that tells a
developer when a change needs a new format, the dry-run command `tenko upgrade check`, the
release artifacts and the release manifest, the operator's procedure for a manual upgrade and
a rollback, the rolling upgrade of a controller cluster (OPS-08), updates installed from the
web UI with their probation and switch back (OPS-24, TGL-23), the version layout that the
service managers run from, and the module switch (OPS-25). Requirements are cited by ID and defined in [REQUIREMENTS.md](REQUIREMENTS.md);
the profile toggle TGL-23 is defined in [SECURITY-PROFILES.md](SECURITY-PROFILES.md).

## Abstract

A Tenko DDI node has a binary and a data directory. The binary has a version, such as 0.2.0.
The data directory has a format, a whole number such as 1, which changes only when the stored
data changes. A binary migrates an older format when it starts and refuses a newer format
before it touches anything. The operator checks a new binary against a copy of the data with
`tenko upgrade check`, switches to it, and can go back, because the previous version stays
installed and the store is copied before it is migrated. An installation that runs from the
version layout can do the same from the web UI, with a verified download, a dry run, and an
automatic switch back when the new version does not become ready. A controller cluster is
upgraded by hand, one member at a time, and migrates its data once every member runs the new
binary.

## Conventions

In this document "must" and "must not" mark a rule that the product, the developer or the
operator cannot skip without breaking an upgrade or losing data. "Should" marks a
recommendation that has a reason, given where it appears. "May" marks a free choice. Paths
use the Linux form (`/var/lib/tenko`) unless the text names Windows; on Windows the data
directory is the `data_dir` of the configuration, by default `C:\ProgramData\Tenko`.
Versions in examples (0.1.0, 0.2.0) and the host name `ddi.example.org` are examples. Where
this document and the code disagree, the code is right and the document has a defect.

## Contents

1. [Overview](#1-overview)
2. [Terminology](#2-terminology)
3. [Data-directory format](#3-data-directory-format)
4. [The migration convention](#4-the-migration-convention)
5. [`tenko upgrade check`](#5-tenko-upgrade-check)
6. [Releases](#6-releases)
7. [Manual upgrade and rollback](#7-manual-upgrade-and-rollback)
8. [Updates from the UI](#8-updates-from-the-ui)
9. [The layout and the service managers](#9-the-layout-and-the-service-managers)
10. [Modules](#10-modules)
11. [Open items](#11-open-items)

## 1 Overview

Three things change when an installation moves to a new version: the binary, the data on
disk, and what the operator has to do. Tenko keeps them apart.

- The **version** of the binary is a Semantic Versioning 2.0.0 number: `0.2.0`, or
  `0.3.0-rc.1` for a pre-release. Every release has one.
- The **format** of the data directory is a whole number: `1`, `2`, and so on. It is raised
  by a change to stored data and by nothing else, so many versions share one format.
- The **layout** is how binaries are placed on disk so that a version can be switched by
  moving a link (section 9). It is optional for manual upgrades and required for installs
  from the UI.

Two principles run through every part of the design.

1. **Never open data that is not understood.** A binary compares the format of the data
   directory with its own before it loads keys or opens the store. A newer format is
   refused with a clear error and nothing is touched (section 3.3).
2. **Always keep a way back.** The store is copied before it is migrated (section 3.4), the
   previous version stays installed, and a version installed from the UI that does not
   become ready is switched back (section 8.6).

| Part | What it does | Section | Requirement |
|---|---|---|---|
| Format records | Say which format a data directory has | 3 | OPS-23 |
| Migrations | Convert data from one format to the next at start | 3, 4 | OPS-23 |
| `tenko upgrade check` | Dry-runs the migrations on a copy and reports with an exit code | 5 | OPS-23 |
| Releases and manifest | Binaries, image, checksums and release notes for a tag | 6 | OPS-23, OPS-24 |
| Manual procedure | Stop, back up, check, switch, start, verify, roll back | 7 | OPS-23 |
| Cluster upgrade | `tenko cluster upgrade-check`, the rolling order, the migration run by the leader | 3.7, 5.5, 7.7, 8.10 | OPS-08, OPS-24 |
| Updates from the UI | Notice, release notes, install job, probation, switch back | 8 | OPS-24, TGL-23 |
| Layout | `current` and `previous` links under `<data_dir>/updates` | 9 | OPS-24 |
| Modules | Which parts of the product an installation runs | 10 | OPS-25 |

Operators read sections 3, 5 and 7 to 9. Developers read sections 3 to 5. Whoever cuts a
release reads section 6. Sections 3 to 9 describe a single node, which is what most
installations run; the differences of a controller cluster are in sections 3.7, 5.5, 7.7 and
8.10.

## 2 Terminology

| Term | Meaning |
|---|---|
| Data directory | The directory named by `data_dir` (`--data-dir`, `TENKO_DATA_DIR`). It holds `store/`, `kek/`, `tls/`, `logs/`, `upgrade-backups/` and `updates/`. |
| Store | The replicated store of a node, in `<data_dir>/store`: the Raft log `log.redb`, the state file that `sm.current` names (`sm.redb` before the first snapshot), `snapshots/` and the format marker. |
| Version | The release number of a binary (SemVer). `tenko --version` prints the version of the executable you ran; on a Linux node, run through `/opt/tenko/cli/tenko`, that is the version the service runs. |
| Format | The version of the on-disk layout of the data directory, a whole number. The current format of a binary is printed by `tenko upgrade format`. |
| Marker | The file `<data_dir>/store/format`, which names the format. Read before the store is opened. |
| Stored record | The single row of the table `sys.format` inside the store, which also names the format. Replicated with the data. |
| Migration | The code that turns the data of format N-1 into format N. One file per format, `v<N>.rs`. |
| Registry | The list of migrations compiled into a binary (`MIGRATIONS`), the format table (`FORMATS`) and the number `CURRENT`. |
| Dry run | A migration run on a copy of the data that is thrown away, to find out whether the real run would pass. |
| Fixture | A small data directory of format N written by a binary of format N and kept in the repository, so that later binaries prove that they can open it. |
| Release | A tagged version with its binaries, image, checksums and notes. |
| Manifest | `releases.json`: the machine-readable list of releases that installations read (section 6.3). |
| Asset | One downloadable file of a release for one platform, such as `tenko-0.2.0-linux-x86_64`. |
| Platform | `<os>-<arch>` as Rust names them: `linux-x86_64`, `windows-x86_64`. |
| Layout | The directory `<data_dir>/updates` with one directory per installed version and the links `current` and `previous` (section 9). |
| `current`, `previous` | Links (symbolic links on Linux, directory junctions on Windows). The service manager starts the binary in the directory that `current` points at. |
| Bootstrap binary | The executable that lays the layout out the first time: the installer's copy of the release in its own temporary directory on Linux (removed when the installer ends), or the file that ran `tenko service install` on Windows. Installers up to 0.0.11 left it at `/usr/local/bin/tenko` (section 9.5). |
| Install job | The job of kind `sys.update` that installs a version from the UI. |
| Attempt record | `<data_dir>/updates/attempt.json`: the state of the last install. |
| Probation | The period after an install in which the new version must become ready or be switched back. |
| Switch back | Pointing `current` at the previous version again and restarting. |
| Service manager | systemd, the Windows Service Control Manager, or another supervisor that restarts the server when it exits with status 12. |
| Step-up | A fresh sign-in: the session must have authenticated within the last 5 minutes. |
| Air-gapped | An installation that never contacts the release source (`updates.air_gapped = true`). |
| Module | A part of the product that an installation runs or not: `ipam`, `dns`, `dhcp`, `discovery` (OPS-25). |

## 3 Data-directory format

### 3.1 The two records

A data directory names its format in two places that must agree.

| Record | Where | Written | Read |
|---|---|---|---|
| Marker | `<data_dir>/store/format` | Atomically: written to `format.part`, synced, renamed over the old marker | Before the store is opened |
| Stored record | Table `sys.format`, one row, inside the store | In the same write batch as each migration | After the store is opened |

The marker is a text file. Only the first line counts; later lines are informational and
unknown ones are ignored, so a newer binary may add lines without breaking an older reader.

```text
tenko-data-format 1
written-by 0.1.0
```

The marker exists so that a binary that does not know a format can refuse the directory
without opening a single redb file. The stored record exists so that the format travels with
the data: it is replicated, and snapshots and copies of the store carry it. The current
format of a binary is printed by

```
tenko upgrade format
```

### 3.2 What `tenko serve` does at start

`tenko serve` compares the marker with its own format before it loads the key-encryption
keys, then settles the rest in the `store` start step.

| Found | What happens | If refused |
|---|---|---|
| No store | The directory is new. The store is created and both records say the current format. | |
| The current format | The server starts. A record that is missing is written. | |
| An older format, every migration present | The closed store is copied aside (section 3.4), the store is opened, and every migration runs in turn (below). In a controller cluster the migration waits for the leader (section 3.7). | |
| An older format, too little free space for the copy | The start is refused with `upgrade.no_space` before anything is changed (section 3.4). | Exit 4 |
| An older format, a migration missing | The start is refused with `upgrade.migration_missing`. Upgrade through an intermediate release that has the missing step. | Exit 4 |
| A newer format | The start is refused with `upgrade.format_newer` (section 3.3). | Exit 3 |
| Records that disagree | The start is refused with `upgrade.format_mismatch` (section 3.5). | Exit 4 |

A migration step is one write batch. The batch holds the mutations of the migration, the
bump of the stored record and an audit record `sys.upgrade.migrate` whose context names
`from`, `to`, `summary` and `binary`. The data and its format number therefore change
together or not at all. The batch has a precondition on the stored record, so two writers
cannot both migrate. The marker follows each committed step. A migration from format 1 to
format 3 runs two steps and commits two batches.

The start log says what happened. The `store` step line carries the format in its summary:

```
step 2/13 store ready in 101 ms: opened at revision 15, audit head 17, data format 1, ...
step 2/13 store ready in 640 ms: opened at revision 15, audit head 18, data format 2 (migrated from format 1 in 1 step(s)), ...
```

A migration that fails does not commit its batch and does not move the marker. The start
stops at the `store` step with `upgrade.migration_failed` and exit status 4, and the log
names the copy that was taken before the migration. Steps that had committed earlier stay
committed: after a failure in step 2 of 2 the store is at format 2. The next start of the
same binary resumes from there and takes a new copy of the store as it is then. Because only
the newest three copies are kept, an operator who retries a failed migration more than twice
should first have the service account move the original pre-migration copy out of
`upgrade-backups` ([backup.md](backup.md) section 3).

A migration runs before the server reports ready. On a large store the copy and the
migration can take longer than the 120 seconds that `TimeoutStartSec=` of the systemd unit
allows. While a start copies and migrates the store, `tenko serve` therefore sends
`EXTEND_TIMEOUT_USEC=90000000` (90 seconds) to systemd every 30 seconds, with the status
text "copying and migrating the data directory". The operator does not need to raise
`TimeoutStartSec=` for a migration. The extension ends when the `store` step ends, and the
timeout applies again to the rest of the start, so a start that hangs in another step still
fails after 120 seconds. Outside a systemd unit nothing is sent. `tenko upgrade check` runs
the same migrations, so its run time is a good estimate of how long the `store` step takes.

### 3.3 A newer format is refused

A binary whose format is older than the directory's refuses to start. It does so before it
loads keys or opens the store, so nothing is changed, and it exits with status 3 (a
deployment error that a restart cannot fix, which the systemd unit does not retry):

```
upgrade.format_newer: the data directory has format 2, newer than format 1 that tenko 0.0.1
reads: run the newer version, or restore the copy taken before the upgrade
(docs/upgrades.md)
```

There are two ways out: run a binary that knows the format, or restore a copy of the data
directory made before the format was raised (section 7.6). Starting an older binary on a
migrated directory is never a repair; the refusal protects the data.

### 3.4 Copies before a migration

When a migration is needed, `tenko serve` copies the closed store before it opens it:

```
<data_dir>/upgrade-backups/<UTC time>-format-<from>-to-<to>/store
```

for example `upgrade-backups/20261009T201502Z-format-1-to-2/store`. The names sort by time.
The newest 3 copies are kept and older ones are removed after a new copy succeeds.

A copy holds the Raft log `log.redb`, the state file that `sm.current` names, `sm.current`
itself, the marker, and `snapshots/` (unfinished `.part` files excluded). Every copied file
is synced. A copy is taken only from a store that no process has open, because redb files
are consistent only when closed; a store that is open elsewhere makes the copy fail with
`upgrade.in_use`.

The copy is a rollback point for the store, not a backup of the installation: it holds no
keys, certificates, logs or configuration. A backup made as in [backup.md](backup.md)
(section 7.2) is the full one: it holds the whole installation, and the key-encryption key
is kept apart from it.

Before it copies, `tenko serve` measures `<data_dir>/store` and the free space of the file
system that holds `<data_dir>/upgrade-backups` (of its nearest existing parent directory when
`upgrade-backups` does not exist yet). The copy needs the size of the store, a tenth more and
64 MiB. When the file system has less, the start is refused with `upgrade.no_space` and exit
status 4, and nothing is changed:

```
/var/lib/tenko/upgrade-backups has 1.0 MiB free, the copy of the store before the migration needs 3.0 MiB: free 2.0 MiB and start again (nothing was changed)
```

The problem carries the parameters `needed` and `available` in bytes. Free the space (the
service account deletes its own files, [backup.md](backup.md) section 3) or enlarge the
volume, and start again. `tenko upgrade check` makes the same test ahead of time (section
5.2).

### 3.5 Records that disagree

The marker and the stored record may differ in one harmless way: a migration committed and
the process stopped before the marker followed. The store is then ahead of the marker by a
format the binary knows, and the next start repairs the marker and logs a warning. The other
disagreement that can occur is refused with `upgrade.format_mismatch` and exit status 4: the
marker names a newer format than the store holds. That means that the store files do not
belong to this data directory or that the marker was edited. Restore a matching copy; do not
edit the marker to make the message go away.

A stored record that names a format newer than the binary knows is the newer-format refusal
of section 3.3, whatever the marker says.

### 3.6 Directories from before format versions

A data directory without a marker and without a stored record was written before format
versions existed. It is format 1. The first start of a binary that knows formats writes both
records. `tenko upgrade check` reports such a directory with `"legacy": true`.

### 3.7 Migration in a controller cluster

The members of a controller cluster share one replicated store, so the format of its data is
one number for the whole cluster. A migration is a write to that store. While a voter still
runs a binary that does not know the new format, the cluster must not migrate: that voter
would read data it does not understand. The migration therefore waits for the last member
(OPS-08, R26).

A member of a controller cluster (a node with more than one Raft member) behaves as follows
when its binary knows a newer format than the store holds:

1. It takes the pre-migration copy of its own store, as a single node does (section 3.4),
   and opens the store at the old format. It does not migrate. The `store` step line says:

   ```
   step 2/13 store ready in 88 ms: opened at revision 15, audit head 17, data format 2, the migration to format 3 waits until every member runs a binary that knows it; the leader runs it then, ...
   ```

2. After each start it reports its binary in its member record: the version, the protocol
   majors, the Raft wire version (`openraft-0.9/cbor-1`) and the data formats its binary
   knows. The audit record `cluster.member.announce` is written when the record changed.
3. The leader runs the leader service `upgrade.migrate`, which `GET /api/v1/system/status`
   lists under `leader.services`. Every 10 seconds it compares the stored format with the
   newest format of its own binary. When the member record of every member, voters and
   learners, lists that format, it runs the migrations, each in one batch fenced with the leader epoch, so a leader that
   was deposed cannot migrate. The audit records are the same `sys.upgrade.migrate` records
   as on a single node. Otherwise it logs once which members block the migration. Learners
   block it as voters do, because a learner's writes reach the data as well. A member without
   a member record blocks it; a learner that never wrote one (it never started) is taken out
   with `tenko cluster remove <id> --yes` ([cluster.md](cluster.md) section 12.3).
4. Every member refreshes every 10 seconds. Its local marker follows a migration that the
   leader committed, so that an older binary on that member refuses the directory before it
   opens the store (section 3.3).

`GET /api/v1/system/status` of every member has the optional field `data_format`:

```json
{
  "stored": 2,
  "binary": 3,
  "pending": {
    "target": 3,
    "blocked_by": [
      { "node": 1002, "version": "0.1.0", "data_format": 2 }
    ]
  }
}
```

`stored` is the format of the data and `binary` the newest format of the binary that
answers. `pending` is absent when nothing waits. `blocked_by` names the members whose binary
does not know `target` yet; it is empty while the leader is about to migrate. While a
migration waits, the status carries the warning `upgrade.migration_blocked` with the
parameters `stored`, `target` and `nodes`.

A joining controller whose binary does not know the format the cluster stores is refused
with `cluster.join.format_newer`. The procedure for the whole cluster is section 7.7.

A known limit, for the cluster track: nothing stops a member that already runs an older
binary from writing after the migration. A member that was down while the leader migrated
and starts again on the older binary finds its marker and the stored record at the old
format (they move only while it runs), so it starts and writes as the older release does.
On a single node this cannot happen: the older binary reads the marker and refuses the
directory before it opens the store (section 3.3). The fix, that the leader refuses
forwarded writes from a member whose record does not list the stored format, is not built.
Until it is, upgrade every member of a cluster while all of them run.

A member never skips a committed entry of the replicated log, and never applies one it can
read only in part. If its binary cannot read one (a write of a newer release, with a value or
a field the older release does not know, reached a member that still runs it), its store
stops applying the log at that entry and the member serves nothing newer:

- the server log has an error line with the code `sys.store.apply_stopped`, the index and
  term of the entry and the reason;
- `GET /api/v1/health/ready` answers 503 with the reason `store_stopped`;
- `GET /api/v1/system/status` carries the warning `sys.store.apply_stopped` with the
  parameters `index` and `term`;
- the leader shows the member as lagging.

Upgrade that member's binary to the release the leader runs and start it again: it applies
the entry and catches up. Nothing of the entry was applied, so nothing has to be repaired.

A field in the envelope of the entries themselves is refused one step earlier: the older
member refuses to append such entries (`cluster.wire.payload`), so it falls behind and the
leader shows its lag (`tenko cluster members`, the metric `tenko_raft_lag_entries`), while its
own readiness and status show nothing yet. When a majority of the voters refuse or stop at an
entry, the cluster commits nothing more and accepts no writes until enough of them run a
release that reads it. This is what the rolling order prevents: a release writes nothing that
an older member cannot read before every member runs a binary that can read it.

## 4 The migration convention

This section is for developers. It answers three questions: when does a change to stored
data need a new format, what does a format change consist of, and how is it proved to work.
The same rules are stated in the module comments of `crates/tenko/src/upgrade/migrations`
and in `crates/tenko-core/src/codec/mod.rs` (rules for stored types).

### 4.1 When a change needs a new format

Stored records are read tolerantly: a binary ignores a field it does not know, so that an
older release reads what a newer one wrote. A replicated batch is read exactly: a member
whose binary does not know one of its fields or values stops until its binary is upgraded
(section 3.7). For the same reason a field of the write batch, its audit drafts or the Raft
entry is never removed while a log entry that holds it may still be applied.

The format number answers one question: can a binary that does not know a change open the
data safely? The question has two halves, and both must be asked.

1. **Forward.** Can the new binary read everything that earlier releases wrote? It always
   must. If the old bytes still decode as they are, nothing has to be converted. If they do
   not, the change needs a migration that converts them.
2. **Backward.** After the new binary has written data, does an older binary still work
   correctly on it? If the older binary ignores what it does not know and misreads nothing,
   the format number stays. If it would misread, fail on a request, or not find data that
   exists, the format number must go up, so that the older binary refuses the directory
   instead of working on it wrongly.

The result for common changes:

| Change | New binary reads old data as it is | Older binary works on data the new one wrote | New format |
|---|---|---|---|
| A field with `#[serde(default)]` is added to a stored type | Yes | Yes: it ignores the field and drops it when it rewrites the record | No |
| A table is added that no older code reads | Yes | Yes | No |
| The encoding of a key changes | No | No | Yes, with a migration that rewrites the keys |
| A table is renamed or split | No | No | Yes, with a migration |
| The encoding of a value changes | No | No | Yes, with a migration |
| A field is renamed or its type changes | No | No | Yes, with a migration (and avoid it: stored fields are never renamed or retyped) |
| A new variant of a stored enum is written into existing records | Yes | No: an older binary cannot decode the variant | Yes; the migration may be empty |
| The files of the store change (a new file, a different snapshot layout) | Depends | No | Yes; the copy code of `tenko-store` must learn the file |

Two examples show the judgment.

**An optional field: no new format.** A release adds `comment: Option<String>` with
`#[serde(default)]` to a stored type. Stored values are CBOR maps keyed by field name. The
new binary reads an old record and finds no `comment`, so the field is `None`. An older
binary reads a new record and meets a key it does not know; serde ignores it, unless the
type rejects unknown fields with `#[serde(deny_unknown_fields)]`, which a stored type should
not do for exactly this reason. If the older binary then rewrites the record, the comment
is gone. Nothing is misread; the only loss is the data of the new feature, and only
in the case of a rollback. A format number would do harm here: it would make the older
binary refuse a directory that it can work on, and take away the cheap rollback. The rules
for stored types make this case safe: new fields carry `#[serde(default)]`, and fields are
never renamed or retyped.

**A key encoding: new format.** A release stores the keys of a table in lower case so that
lookups ignore case. The new binary looks up `core` and finds nothing, because the old rows
sit under `Core`: the data appears to be missing, and no error says so. An older binary on
migrated data fails the other way round: it looks up `Core`, finds nothing, and may create a
`Core` row next to the `core` row. Both failures are silent. The change needs a new format
with a migration that rewrites the keys, and the format number makes the older binary refuse
the migrated directory. The only way back is the copy of the store taken before the
migration (section 3.4).

A test that settles doubtful cases: run the new binary on a copy of a data directory written
by the previous release, use the changed feature, stop it, and start the previous release on
the result. If the previous release works correctly, apart from not showing the new feature,
the format stays. If it shows wrong data, fails on a request, or cannot find data that
exists, raise the format.

A migration may be empty. When the new binary can read the old data as it is but an older
binary must be kept away from what the new one writes (the enum variant in the table), the
migration returns no mutations and only the bump of the format takes effect.

When the answer is not clear, the developer should raise the format. A needless raise costs
a rollback path: the older binary refuses the directory and the store must be restored from
a copy. A missing raise costs data. The pull request description must state the answer to
both halves of the question, even when it is "no new format".

**A recorded exception: the takeover state `silencing`.** The table asks for a new format
when a new variant of a stored enum is written. By the owner's decision the state
`silencing` of `TakeoverState` (table `migrate.takeovers`, WP14.2) came without one. A takeover
row holds that state while a takeover window is open, from the silencing notice to the
commit or the rollback, minutes in all; a new format would make every older binary refuse
every data directory for that. A takeover whose rollback failed holds it longer, for days if
nobody acts: its job has ended `failed` and its row stays `silencing` until a person reverts
the takeover, which starts a job of kind `migrate.takeover.restore`. Instead, the rule is: **do not downgrade while a takeover
window is open.** A release from before the state cannot read a takeover row in the state
`silencing`, and it cannot move the row on either, because it does not know the takeover
job. Meanwhile every read of the takeover records fails, and with it every finding of the
mirrored sources and of the takeovers, `migrate.mirror.scope_active` included: the scan of the takeover table
stops at the row it cannot decode, and the system status then leaves out all mirror
findings. The way out is to upgrade again, or to end the window (commit or roll back) before
any downgrade. A stuck takeover (the finding `migrate.takeover.both_silent`, case `stuck`)
counts as an open window: finish the way back before a downgrade, as
[the takeover script's README](../deploy/windows/takeover/README.md) says ("Going back by
hand"). Its last step starts the restore job, which must have succeeded.
**Do not downgrade while a restore job is open either.** A release from before the restore
job has no handler for its step and does not count the job as a hold, so a person can change
the scope and its zones while the takeover is half restored. Each restore batch is atomic,
and a new revert after the upgrade goes on from the images that are left.
**Nor while a revert job is open** (kind `migrate.takeover.revert`): let it end, or cancel it,
first. A release from before the revert has no handler for its steps, so the job fails there.
When its first step was done, the scopes are off, and the undo waits for a person on the Jobs
page; until then the job holds the scopes. **After a revert that failed or was canceled** and
left the scopes off, finish the way back before a downgrade, as
[the takeover script's README](../deploy/windows/takeover/README.md) says ("Going back by
hand"), until either the takeovers are `reverted` or Tenko serves the scopes: an older release
does not know the case `revert_failed`, and once the run is closed it raises no finding for a
scope that no server answers. Nothing is needed when Windows serves the network, the scopes
are deleted in Tenko and the run is closed. The fields that came with the state are serde
defaults and need no format. The fixture tests in `crates/tenko-core/src/migrate.rs` check both
halves.

**Without a new format: `dns_reverse` in a queued create of a prefix.** Release 0.0.19 and older
refuse this field in the input of a new prefix. A cut-off controller keeps that input in its
queue, and after the heal it stands in the record of the settled change (table
`ipam.queued_changes`, [partitions.md](partitions.md) section 5). On such a record,
`GET /queue/conflicts` of an older release fails for every user, and an older release moves a
file that still waits in the queue aside to `<id>.json.bad` and does not apply it. The prefix
itself is read as before, and so is a queued create without the setting. The rule is: **before a
downgrade of a cluster to 0.0.19 or older, let every controller settle its queue, and let the
authors re-apply or discard their settled changes.** After a downgrade without this, the way out
is to upgrade again.

### 4.2 What a format change consists of

Every change to stored data that needs a new format raises `CURRENT` by one and adds exactly
one migration, in the same pull request as the change itself:

1. the change to the stored data in the application code;
2. `CURRENT` raised by one in `crates/tenko/src/upgrade/migrations/mod.rs`;
3. one new file `crates/tenko/src/upgrade/migrations/v<N>.rs` with a type that implements
   `Migration` (`to()` returns N);
4. `mod v<N>;` and `&v<N>::V<N>` in `MIGRATIONS`, and a `FormatInfo` line in `FORMATS` with
   the version, the first release that writes it (`since`) and a one-line summary;
5. a unit test of the migration, built on `MemStore`;
6. the fixture `crates/tenko/tests/fixtures/datadir/v<N>/` (section 4.5);
7. an entry under `## [Unreleased]` in `CHANGELOG.md`: under `### Changed`, naming the
   format; under `### Action required` when the operator has to do something; saying that a
   return to the previous release needs the pre-migration copy;
8. a change to this document when the convention itself changes.

Unit tests in `migrations/mod.rs` fail when the registry has a gap (every format from the
initial one to `CURRENT` needs its migration) or when `FORMATS` does not list every format
once, in order. The compatibility test fails when the fixture of the current format is
missing.

A migration stays in the registry for as long as upgrades from the format it starts at are
supported. A binary that finds a format with a missing step refuses it with
`upgrade.migration_missing` and tells the operator to upgrade through an intermediate
release. Removing a migration is therefore a decision about which upgrade paths end; it
needs an entry under `### Action required` in the changelog of the release that does it.

### 4.3 The `Migration` trait

```rust
pub trait Migration: Send + Sync {
    /// The format this migration produces; it runs on a store at `to() - 1`.
    fn to(&self) -> u32;

    /// What the migration does, in English, for the log and `tenko upgrade check`.
    fn summary(&self) -> &'static str;

    /// The mutations that turn the data of `view` (at format `to() - 1`) into format
    /// `to()`. The runner commits them in one batch with the bump of the stored format.
    fn plan(&self, view: &dyn ReadView) -> Result<Vec<Mutation>, MigrationError>;

    /// The next chunk of work to commit while the data is still at `to() - 1`, starting at
    /// `from` (empty first, then the last chunk's `next`); `None` when nothing is left.
    /// Empty by default.
    fn chunk(&self, view: &dyn ReadView, from: &[u8]) -> Result<Option<Chunk>, MigrationError> {
        Ok(None)
    }
}
```

`plan` reads a consistent view of the store at the previous format and returns the
mutations (`Put`, `Delete`, `Bump`). It does not write: the runner adds the bump of the
stored format record and the audit record `sys.upgrade.migrate` to the same batch and
commits it. `MigrationError::Data(reason)` is the way to refuse data that cannot be
migrated; `StoreError` converts into `MigrationError` with `?`.

A migration must follow these rules:

- It must be self-contained. It names its tables and decodes its keys and values itself,
  not through the application types that later releases change. A migration that calls the
  current application code breaks the day that code moves on.
- It must be deterministic. It reads no clock, no random source, no file and no network.
- It must not lose data silently. Where the old data cannot be converted without choosing
  between two rows, it returns an error that names the rows (see the example) and the
  operator resolves the conflict before upgrading.
- It must keep its memory in proportion to the rows it changes, not to the whole table,
  where that is possible; for a large table it follows section 4.6.

### 4.4 Worked example: adding format 2

The example below predates the real format 2, which Slice 3 took for its contract types (an
empty migration, `crates/tenko/src/upgrade/migrations/v2.rs`, so that a Slice 2 binary
refuses a Slice 3 data directory). Read it as the next format: the steps are the same with
every number one higher.

Release 0.3.0 makes label names case-insensitive by storing them in lower case. The table
`ipam.labels` is an invented table for this example; it is not a table of the product. The
change satisfies neither half of the rule in section 4.1, so it needs format 2.

**Step 1: the migration.** The file `crates/tenko/src/upgrade/migrations/v2.rs`:

```rust
//! Format 2: the keys of `ipam.labels` are stored in lower case.

use std::collections::BTreeMap;

use tenko_core::{
    TableName,
    codec::{decode_key, encode_key},
};
use tenko_store::{KeyRange, Mutation, ReadView};

use super::{Migration, MigrationError};

/// The table whose keys change. The name is written out here and not taken from the
/// application code, which moves on while this migration must not.
const LABELS: TableName = TableName::from_static("ipam.labels");

/// The migration from format 1 to format 2.
pub struct V2;

impl Migration for V2 {
    fn to(&self) -> u32 {
        2
    }

    fn summary(&self) -> &'static str {
        "stores the keys of ipam.labels in lower case"
    }

    fn plan(&self, view: &dyn ReadView) -> Result<Vec<Mutation>, MigrationError> {
        let mut seen: BTreeMap<String, String> = BTreeMap::new();
        let mut mutations = Vec::new();
        for (key, row) in view.scan(&LABELS, KeyRange::all(), usize::MAX, false)? {
            let name: String = decode_key(&key).map_err(|error| {
                MigrationError::Data(format!("a key of ipam.labels does not decode: {error}"))
            })?;
            let lower = name.to_lowercase();
            if let Some(other) = seen.insert(lower.clone(), name.clone()) {
                return Err(MigrationError::Data(format!(
                    "the labels `{other}` and `{name}` differ only in case; rename one first"
                )));
            }
            if lower != name {
                mutations.push(Mutation::Delete { table: LABELS, key });
                mutations.push(Mutation::Put {
                    table: LABELS,
                    key: encode_key(&lower),
                    value: row.value,
                });
            }
        }
        Ok(mutations)
    }
}
```

Two labels that differ only in case are a conflict that the migration cannot resolve; it
returns an error, the start (or the dry run) fails, and nothing is changed.

**Step 2: the registry.** In `crates/tenko/src/upgrade/migrations/mod.rs`:

```rust
mod v2;

pub const CURRENT: u32 = 2;

pub const FORMATS: &[FormatInfo] = &[
    FormatInfo {
        version: 1,
        since: "0.1.0",
        summary: "the initial format: ...", // unchanged
    },
    FormatInfo {
        version: 2,
        since: "0.3.0",
        summary: "the keys of ipam.labels are stored in lower case",
    },
];

pub static MIGRATIONS: &[&dyn Migration] = &[&v2::V2];
```

**Step 3: the application change.** In the same pull request, the code that writes and looks
up label names uses lower case.

**Step 4: a unit test.** In `v2.rs`, build a `MemStore` in the old layout, run `plan`, commit
the result and read it back. The tests of `datadir.rs` show the pattern. At least these
cases are covered: the keys are rewritten and the values are kept (shown below), and two
rows that differ only in case are refused with `MigrationError::Data` (a second test of the
same shape).

```rust
#[cfg(test)]
mod tests {
    use tenko_core::{Principal, SystemComponent, Timestamp};
    use tenko_store::{MemStore, ReadConsistency, Store, WriteBatch};

    use super::*;

    fn batch(mutations: Vec<Mutation>) -> WriteBatch {
        let mut batch =
            WriteBatch::new(Principal::system(SystemComponent::Store), Timestamp::now());
        batch.mutations = mutations;
        batch
    }

    #[tokio::test]
    async fn keys_are_lower_cased_and_values_are_kept() {
        let key = |name: &str| encode_key(&name.to_owned());
        let store = MemStore::default();
        store
            .propose(batch(vec![Mutation::Put {
                table: LABELS,
                key: key("Core"),
                value: b"row".to_vec().into(),
            }]))
            .await
            .expect("seed the old layout");

        let view = store.read(ReadConsistency::Local).await.expect("view");
        let mutations = V2.plan(view.as_ref()).expect("plan");
        drop(view);
        store.propose(batch(mutations)).await.expect("migrate");

        let view = store.read(ReadConsistency::Local).await.expect("view");
        assert!(view.get(&LABELS, &key("Core")).expect("read").is_none());
        let row = view.get(&LABELS, &key("core")).expect("read").expect("row");
        assert_eq!(row.value.as_ref(), b"row");
    }
}
```

**Step 5: the fixture.** With the new binary:

```
export TENKO_UI_STUB=1
TENKO_REGENERATE_FIXTURES=1 cargo test -p tenko --test upgrade_compat
```

This writes `crates/tenko/tests/fixtures/datadir/v2/` (section 4.5). Before it, extend
`populate` and `objects` in `crates/tenko/tests/upgrade_compat.rs` so that the new fixture
holds data of the kind that changed, here a label. The comparison for the older fixtures
must keep ignoring objects that did not exist when they were written; adjust the helper
and never an old `expected.json`. Review the diff: `v2/` is new, `v1/` is unchanged.

**Step 6: run the checks.**

```
cargo nextest run -p tenko
cargo clippy --workspace --all-targets -- -D warnings
```

The compatibility test migrates the `v1` fixture with the new binary and finds its objects,
and opens the `v2` fixture without a migration.

**Step 7: look at the dry run.** Copy the `v1` fixture to a scratch directory and run the
new binary's check on it. The report names the step:

```
tenko 0.3.0 (data format 2) checked /tmp/tenko-v1
found: data format 1
  migrated to format 2: stores the keys of ipam.labels in lower case
result: a migration is needed and passed on a copy; tenko serve copies the store aside and migrates at its next start (exit 10)
```

**Step 8: the changelog.** Under `## [Unreleased]`:

```
### Changed

- Data format 2: label names are stored in lower case. The first start of this version
  copies the store to `upgrade-backups/` and migrates it; going back to 0.2.x needs that
  copy (docs/upgrades.md).
```

### 4.5 Fixtures and the compatibility test

The test `crates/tenko/tests/upgrade_compat.rs` opens a data directory of every earlier
format with the current binary and finds its objects. A fixture is the directory
`crates/tenko/tests/fixtures/datadir/v<N>/`:

| File | Contents |
|---|---|
| `store/` | The closed store written by a binary whose format is N, with its marker |
| `fixture-kek.hex` | The key-encryption key of the fixture, made for it and protecting nothing else |
| `expected.json` | The format, the version that wrote it, and the objects the test must find (prefixes, addresses, hosts, VLANs; from format 8 on the DNS zones, each with whether it is served; from format 10 on the zone scopes that receive IPAM names, with their mapping; from format 11 on the interfaces that keep Windows' key of a mirrored reservation, with the key) |

For every fixture the test copies it to a fresh node, runs `tenko upgrade check --json` (the
verdict is `current` for the current format and `migration_needed` for an earlier one),
starts the server, signs in, lists the objects through the API and compares them with
`expected.json`, asks `/system/updates` for the format, stops the server, and checks that a
migrated start left a copy in `upgrade-backups` and that the marker names the current
format.

The test's nodes run the `controller` and `dns` roles, so that the zone routes answer. The
generator writes the objects through the API on a node in the mode of the earlier fixtures
(reverse proxy). From format 8 on that node has no integration listener
(`[integrations] listen = []`), so the fixture holds no integration certificate; after the
node stops, the generator creates one unserved secondary zone in the closed store through
the zone service, stamped as a takeover run's create stamps it, and the test finds it
unserved after the start. No earlier fixture holds a zone; that a zone written before format 8 reads as
served is a unit test of `tenko-core`. From format 10 on the generator also creates a primary
zone through the API and maps its scope `inside` to every IPAM name, and the test finds the
mapping. The upgrade to format 10 changes no view: a stored view whose weighed scopes receive
different IPAM names stays as it was, and a later write that keeps its weighing passes.
From format 11 on, after the node stops, the generator also creates a reserved host in the
closed store through the IPAM service, as a mirror of a Windows DHCP server writes it: its
interface keeps Windows' key of the reservation (`windows_key`) and has no MAC address or
client identifier. The test finds the key after the start. A request cannot set the key
(`ipam.interface.windows_key_internal`), and the planner sets it only in a data directory of
format 11, so a format 10 member of a cluster in a rolling upgrade never meets one, and a release before format 11 refuses the data directory as a newer format (section 3.3) before it reads one.

A fixture holds key material, and it holds it on purpose. `fixture-kek.hex` is the
key-encryption key of the fixture, in plain text. The store holds the vault rows that a
controller writes at its first start, sealed under that key, among them the private key of
the internal certificate authority that the node made for itself. These keys were generated
for the fixture alone, no installation ever used them, and they protect nothing outside the
fixture, so reading them gives access to nothing. They are kept because the compatibility
test must show that the key rows of a real data directory survive an upgrade and still
open. This is the only key material that the repository holds on purpose. A fixture never
holds a key, token or certificate issued to or by anything real, and a new fixture adds no
kind of key material that the earlier ones did not hold.

The rules for fixtures:

- The fixture of format N is written once, by the binary that introduces format N, and then
  never changed. Fixtures of earlier formats stay as they are for good; they are what proves
  that old directories still open. Regenerating the fixture of the current format while its
  release is not yet cut is allowed: the redb files differ at every generation (time
  stamps, identifiers), and the objects in `expected.json` must not.
- Every format has a fixture. The test fails when the fixture of the current format is
  missing.
- Fixtures use documentation data only: addresses from RFC 5737 and RFC 3849, MAC addresses
  from RFC 7042, host names under `example.com`, `example.net`, `example.org` or `.test`.
- Fixtures stay small. The test fails when all fixtures together exceed 10 MiB, or when a
  fixture from format 7 on (compacted) exceeds 512 KiB; each earlier fixture should stay
  under 1.5 MiB. The limit is a total over all formats and earlier
  fixtures cannot be regenerated, so a new fixture should hold only as much data as it
  needs. The limit was 4 MiB until format 4 (WP7.0): the fixtures of formats 1 to 3 held
  3.42 MiB, most of it the space each redb file sets aside, so the limit was raised once
  rather than the fixtures compressed, which would need a decompressing step in the test
  and change the committed fixtures of earlier formats. From format 7 on the generator
  compacts the redb files of a new fixture before it is kept
  (`tenko_store::format::compact_closed_store`), which leaves about 0.4 MiB instead of
  1.2 MiB; the fixtures of formats 1 to 6 stay as their binaries wrote them, since a
  compaction by a newer redb would no longer prove that the files of the older one open.
  The limit went from 8 MiB to 10 MiB at format 9: formats 1 to 8 held 7.86 MiB and the
  fixture of format 9 adds 0.4 MiB, so the old limit had no room for any new format.

### 4.6 Migrations larger than one batch

The runner commits the plan of a migration as one write batch, and the store limits a batch
to 16 MiB. A migration whose work can exceed the limit returns it in chunks
(`Migration::chunk`, a `Chunk` of mutations, preconditions and the cursor `next` where the
following chunk starts). The runner commits each chunk in a batch of its own, fenced like
the rest, and asks again from a fresh view, handing the cursor back, until the migration
returns `None`; then it commits `plan` with the bump. The rules for chunks:

- A chunk is committed below the new format, so nothing may read its rows before the bump.
- A chunk is idempotent: it is computed as the difference between what the data wants and
  what it holds, so a stop between two chunks is resumed by running the migration again
  from the start (the cursor is not kept), and a migration that runs on finished work
  returns `None`.
- A run reads every row once, a page at a time, from the cursor on: its memory is one page
  and one chunk, whatever the size of the data.
- A chunk expects the versions of the rows it was planned from. A row that changed meanwhile
  makes the chunk fail and the migration fail; the next start, or the leader's next look in
  a cluster, plans again.

Format 9 (`v9.rs`, the name index of IPAM addresses) is the first migration with chunks: at
most 10,000 changes each, about 3.5 MB with the longest names, read in pages of 10,000 rows.
At 1,000,000 addresses a run holds one page of stored addresses (about 5 MB) and one chunk
at a time.

A migration file is frozen once it is merged to `main`: a later change of stored data takes
the next format, never an edit of a step that some data directory may already have run.
For the same reason a build of format N must never open a directory that a later build of
format N wrote: between the merge of a format step and the release that ships it, no tag is
cut and no build is installed on a data directory that is kept (a lab node is wiped before
the release instead). The fixture of such a format is written by a build between two tags,
which carries the version of the last tag: its `written_by` names that tag, not the release
that will ship the format.

### 4.7 Changes to the files of the store

A change to the on-disk files of the store itself (a new file, a different snapshot layout)
needs a new format like any other change, and the code that copies a closed store
(`copy_closed_store` in `crates/tenko-store/src/format.rs`) must learn the file, or the
copy before a migration and the dry run of `tenko upgrade check` would leave it out. A
change of redb's own file format, which a new major version of redb can bring, cannot be done
by a `Migration`, because a migration runs on a store that the current binary has already
opened. It needs a conversion step that runs offline, before the store is opened. That step
does not exist yet (section 11).

## 5 `tenko upgrade check`

### 5.1 Synopsis

```
tenko upgrade check [--config FILE] [--data-dir PATH] [--work-dir PATH] [--json]
tenko upgrade format
tenko upgrade layout [--config FILE] [--data-dir PATH]
```

| Option | Meaning |
|---|---|
| `--config FILE` | The configuration file (also `TENKO_CONFIG`). It names the data directory and the Raft node id (`node.id`) of the store. |
| `--data-dir PATH` | The data directory to check. It overrides `data_dir` of the configuration and `TENKO_DATA_DIR`. The server that uses it must be stopped. |
| `--work-dir PATH` | The directory under which the copy for the dry run goes, in a new subdirectory `tenko-upgrade-check-<id>` that is removed afterwards; the directory itself and its other files stay, and a directory that did not exist is created and removed again when it is empty. The default is `<data_dir>/upgrade-check`, which is removed afterwards. |
| `--json` | Print the report as JSON. |

Two more options exist for the install job and are not part of the operator interface:
`--disposable` (the directory is itself a throw-away copy and is used in place) and
`--node-id`. `tenko upgrade version` prints the version the binary installs as; the install
job uses it to verify a downloaded file.

### 5.2 What the check does

The check answers one question: can this binary open this data directory, and do its
migrations pass? Run it with the **new** binary, with the server stopped, before switching.

1. It loads the configuration. An invalid one ends the check with exit status 3.
2. It reads the marker. A directory without a store is reported as new and the check ends.
3. It refuses a newer format and a missing migration at once, without copying anything.
4. It refuses a store that another process has open (`upgrade.in_use`, exit status 1),
   because the files of an open redb store are not consistent.
5. It checks that the file system of the work directory has room for the work copy
   (below). Too little room is the problem `upgrade.no_space` with the verdict `failed`.
6. It copies the closed store into the work directory, opens the copy with this binary,
   reconciles the format records and runs every migration on the copy exactly as
   `tenko serve` would, closes the copy and removes it, also after a failure.
7. When the verdict is `migration_needed`, it checks the room for the real pre-migration
   copy in `<data_dir>/upgrade-backups` (section 3.4). Too little room is the same problem,
   `upgrade.no_space`, with the verdict `failed` and exit status 1: the migration would pass
   but the start would be refused.

The check does not load keys and does not need the key-encryption key. It does not modify
any file of the data directory; the only thing it creates there is the work copy, which it
removes. The room it asks for is the room of section 3.4: the size of the store, a tenth
more and 64 MiB, on the file system of the work directory and, for the real copy, of
`upgrade-backups`. Use `--work-dir` when the data volume is short of space. A store of many
gigabytes takes as long to copy as it takes to migrate. The run time is a
good estimate of the migration time at the real start (section 3.2).

### 5.3 Exit codes

| Status | Verdict | Meaning |
|---|---|---|
| 0 | `fresh` | There is no store yet. `tenko serve` creates it at this binary's format. |
| 0 | `current` | The directory is at this binary's format. Nothing to do. |
| 10 | `migration_needed` | The directory is older. Every migration exists and the dry run passed. `tenko serve` copies the store aside and migrates at its next start. |
| 11 | `refused` | This binary cannot use the directory: a newer format, a missing migration, records that disagree, a store that cannot be opened, or a migration that failed in the dry run. |
| 1 | `failed` | The check could not run: the store is open in a running server, a file operation failed, there is too little free space for the work copy or for the copy before the migration (`upgrade.no_space`), or the runtime could not start. |
| 3 | | The configuration is invalid. |
| 2 | | Usage: an unknown option. |

A script that gates an upgrade treats 0 and 10 as go and every other status as stop. Status
10 is not an error: it announces that the real start will migrate.

### 5.4 The report

The text report names the binary, the format it found, each migration of the dry run, the
result and, for a refusal or failure, the problem code and message. A refusal:

```
tenko 0.2.0 (data format 2) checked /var/lib/tenko
found: data format 3
result: refused (exit 11)
upgrade.format_newer: the data directory has format 3, newer than format 2 that tenko 0.2.0 reads: run the newer version, or restore the copy taken before the upgrade (docs/upgrades.md)
```

A directory from before format versions:

```
tenko 0.1.0 (data format 1) checked /var/lib/tenko
found: data format 1 (no format marker: a directory from before format versions)
result: the directory is at this binary's format, nothing to do (exit 0)
```

`--json` prints one JSON object with these fields:

| Field | Type | Meaning |
|---|---|---|
| `verdict` | string | `fresh`, `current`, `migration_needed`, `refused` or `failed` |
| `exit_code` | number | The exit status of the command |
| `binary_version` | string | The version of this binary |
| `binary_format` | number | The format this binary writes |
| `data_dir` | string | The directory that was checked |
| `found_format` | number or null | The format the directory has; `null` when there is no store or the check stopped before it could tell |
| `legacy` | boolean | The directory has no format marker (written before format versions existed) |
| `steps` | array | The migrations of the dry run, in order; each is `{ "to": <format>, "summary": "<text>" }` |
| `problem` | object or null | For `refused` and `failed`: `{ "code": "<code>", "message": "<text>" }` |

```json
{
  "verdict": "migration_needed",
  "exit_code": 10,
  "binary_version": "0.3.0",
  "binary_format": 2,
  "data_dir": "/var/lib/tenko",
  "found_format": 1,
  "legacy": false,
  "steps": [
    { "to": 2, "summary": "stores the keys of ipam.labels in lower case" }
  ],
  "problem": null
}
```

The problem codes:

| Code | Verdict | Meaning |
|---|---|---|
| `upgrade.format_newer` | `refused` | The directory has a newer format than this binary reads |
| `upgrade.migration_missing` | `refused` | A step between the directory's format and this binary's is missing; upgrade through an intermediate release |
| `upgrade.format_mismatch` | `refused` | The marker and the stored record disagree (section 3.5) |
| `upgrade.migration_failed` | `refused` | A migration returned an error; the message names the reason |
| `upgrade.open_failed` | `refused` | This binary cannot open the store files |
| `upgrade.marker_invalid` | `refused` | The marker cannot be read, or `sm.current` names a state file that does not exist |
| `upgrade.store` | `refused` | The store refused a read or a write of the format record |
| `upgrade.in_use` | `failed` | The store is open in another process; stop the server |
| `upgrade.no_space` | `failed` | The work copy, or the copy before the migration, does not fit on the file system (section 3.4) |
| `upgrade.io` | `failed` | A file operation failed; the message names the path |

### 5.5 `tenko cluster upgrade-check`

`tenko upgrade check` looks at one data directory. Before a controller cluster is upgraded,
the new binary also needs to be checked against the cluster as a whole:

```
tenko cluster upgrade-check [--json]
```

Run it with the **new** binary. It reads `GET /api/v1/cluster/members` and
`GET /api/v1/system/status` with the stored sign-in of `tenko login`, like the other
`tenko cluster` commands, and takes the connection options of those commands. `--json` prints
the report as JSON. It changes nothing.

The report has a table with one row per member: `NODE`, `NAME`, `ROLE`, `VERSION`, `MAJORS`
(the protocol majors), `RAFT WIRE`, `FORMATS` (the data formats the member's binary knows)
and `THIS BINARY`, which is `ok` or `REFUSED`. Below it are a line about this binary, the
stored format, a pending migration with the voters that block it, and then either the
rolling order or the reasons why this binary cannot replace members.

This binary fits when all of these hold:

- It speaks the Raft wire version of every member. A new wire version is a change of the
  Raft protocol itself and needs a planned stop of the whole cluster (R19), not a rolling
  upgrade.
- It shares a protocol major with every member.
- It knows the format that the cluster's data is in.

A newer data format of this binary is not a reason to refuse: the cluster keeps the old
format until every member runs a binary that knows the new one (section 3.7).

| Status | Meaning |
|---|---|
| 0 | This binary fits. The report ends with the rolling order. |
| 11 | This binary cannot replace every member. The report names the members and the reasons. |

A member that joined with an older build shows `-` in the columns it has not reported. It
reports them after its next start, and the report says so. Such a member does not make the
check fail. A single controller, which has no member record before its first join, reports
its own version, majors, Raft wire and formats; only its name shows `-` until then.

A worked example. Three controllers run 0.1.0, which knows format 1. The new binary is 0.2.0
and knows formats 1 and 2. Node 1 leads.

```
NODE  NAME                       ROLE            VERSION  MAJORS  RAFT WIRE            FORMATS  THIS BINARY
1     controller-1.example.test  voter (leader)  0.1.0    1       openraft-0.9/cbor-1  1        ok
1001  controller-2.example.test  voter           0.1.0    1       openraft-0.9/cbor-1  1        ok
1002  controller-3.example.test  voter           0.1.0    1       openraft-0.9/cbor-1  1        ok

this binary: version 0.2.0, protocol major(s) 1, Raft wire openraft-0.9/cbor-1, formats 1 to 2
the cluster's data is in format 1
the migration to format 2 waits for controller(s) 1, 1001, 1002

this binary can replace every member. Rolling order, one at a time:
  1. node 1001
  2. node 1002
  3. node 1 (the leader): run `tenko cluster step-down` first, then upgrade it
wait for each member to be ready and caught up (`tenko cluster members`) before the next one
```

The migration to format 2 is listed as waiting because no voter knows format 2 yet. That is
the normal state before an upgrade, not a fault. If node 1002 had reported the Raft wire
`openraft-0.10/cbor-1`, the table would show `REFUSED` for it, the exit status would be 11,
and the end of the report would read:

```
this binary cannot replace every member:
  - node 1002: speaks the Raft wire openraft-0.10/cbor-1, this binary openraft-0.9/cbor-1: a change of the Raft wire needs a planned stop of the whole cluster
```

## 6 Releases

### 6.1 Versions and tags

A release has a Semantic Versioning 2.0.0 version and a git tag `v<version>`: `v0.2.0`, or
`v0.3.0-rc.1` for a pre-release. The `v` belongs to the tag only. The changelog heading, the
manifest and every message use the version without it. Versions are ordered by SemVer
precedence: a pre-release ranks below its release, and build metadata after `+` is shown but
ignored in comparisons.

From version 0.1.0 on, the three numbers say what an upgrade does to the data directory:

- **Patch** (the last number, `0.1.0` to `0.1.1`): fixes and small improvements. A patch
  release never changes the format of the data directory (section 3). An upgrade to it
  migrates nothing, and the step back to the previous patch release is the case "the format
  is the same" of section 7.6: switch the binary back, without restoring the store.
- **Minor** (the middle number, `0.1.x` to `0.2.0`): features, and every release that
  changes the format of the data directory, whatever else it carries. Such an upgrade
  migrates the data when the new binary starts (section 3.2), and the step back needs the
  copy taken before the migration (section 3.4, section 7.6).
- **Major** (the first number): a significant change.

Before 0.1.0, in the 0.0.x series, any release may change the format; the number says
nothing about it, so run `tenko upgrade check` before each upgrade (section 5).

A pre-release tag has the form `vX.Y.Z-rc.N`, with `N` from 1 to 30 and no leading zero; the
release workflow refuses any other pre-release part, so that the search for release
candidates of section 8.13 finds every pre-release.

The version of the `tenko` crate (`crates/tenko/Cargo.toml`) must equal the tag without the
`v`. The binary reports the crate version, and the install job refuses a release file whose
binary reports another version than the manifest names (`update.version_mismatch`).

### 6.2 The release workflow

Pushing a tag `v*` runs `.github/workflows/release.yml`. It does these things:

1. **Verify.** The tag is resolved by its full ref name to its commit (a branch of the same
   name is refused), the commit must be on `main`, the crate version must equal the tag, and
   the changelog has a section `## [<version>] - <date>` for it
   (`node scripts/changelog.mjs notes <version>` fails when it is missing). A tag with a
   pre-release part must have the form `vX.Y.Z-rc.N`, `N` from 1 to 30 (section 6.1). The CI workflow
   (`ci.yml`) must have run to success on the push of that commit to `main`: a commit whose
   CI failed or was canceled is refused, and so is one CI never ran on (CI runs on the last
   commit of each push to `main` and skips a push that changes only documentation). A CI
   run still going is refused too: re-run the release workflow once CI is green. Every later
   job builds that commit, not the tag name.
2. **Build.** The web UI (`npm ci --ignore-scripts`, an audit of the whole dependency tree
   that stops on a high or critical advisory not accepted in `ui/npm-audit-accepted.json`,
   `npm run build` in `ui/`) and then the
   binaries for Linux x86_64 and Windows x86_64 with the real UI embedded. A release build
   refuses the placeholder page that `TENKO_UI_STUB=1` produces, so a release cannot ship
   without its UI. The Linux binary is described below.
3. **Smoke.** The job `smoke-linux` runs the Linux binary on two distributions (below).
4. **Windows.** The Windows binary is signed (when a certificate is configured) in a job of
   its own that holds the signing secrets and runs nothing else; the MSI is built from the
   signed binary, with the WiX toolset and extensions checked against the SHA-256 digests
   that `deploy/windows/build-msi.ps1` pins (a package that changed under its version stops
   the build), signed the same way, and installed, upgraded and removed on the runner
   (`deploy/windows/README.md`).
5. **Image.** The container image is built from the Linux binary of step 2, the same file,
   on a `distroless/static` base pinned by digest (`deploy/Dockerfile`); nothing is compiled
   for it. It is written to an archive and pushed later (step 9).
6. **SBOMs.** A CycloneDX SBOM for each binary, the web UI and the image (below).
7. **Release files.** `SHA256SUMS` and the manifest `releases.json`
   (`scripts/release-manifest.mjs`): every earlier release of the previous manifest is
   checked against the `SHA256SUMS` its own release published before it is kept, and its
   texts are taken from the changelog; `SHA256SUMS` lists `releases.json` itself, and the
   installers, the Proxmox files and the SBOMs are added to `SHA256SUMS`.
8. **Attest.** A build provenance attestation for every release file and an SBOM
   attestation for each SBOM of a binary. Every job checks the files it takes from an
   earlier job against the SHA-256 that job stated, and the image's binary against the
   Linux binary's, so a file replaced between jobs is neither signed, tested, attested nor
   published.
9. **Security round, then the image.** The lab round of `docs/plans/security-audit-plan.md`
   runs on the Linux binary, from the tag's commit. Only after it and the attestations
   passed is the image pushed to the registry, by digest and without a tag, and attested
   (provenance and SBOM, pushed to the registry beside it).
10. **Publish.** The image gets its tags `<version>` and, for a stable release, `latest`,
    pointing at the attested digest; the release text is taken from the changelog section,
    and, last, the release is created with the release files. Immutable releases are on
    for the repository: a published release keeps its files and its tag, and the name of a
    deleted one cannot carry another release. A run that fails is re-run within a day,
    while the artifacts of its finished jobs are kept, and a release that turns out wrong
    is followed by a new version, never made again under its tag.

The Linux binary is built for `x86_64-unknown-linux-musl` on `ubuntu-latest` with
`musl-tools`, so it is one static executable that does not depend on the glibc of the host
(OPS-01, S3-Q10). The build job fails when `file` and `ldd` do not report a static binary.
The file name stays `tenko-<version>-linux-x86_64`, so the manifest and `current_platform`
do not change.

After the build, the job `smoke-linux` runs the binary in `debian:12-slim` and
`rockylinux/rockylinux:9-minimal`, both with only `sh`. As on an installed node, the binary
is put into the version layout of the service account `tenko`, owned by it, and every command
runs as that account, never as root (ADR 0023). Each run prints the version and the
data-directory format, checks `deploy/tenko.example.toml` with `tenko config check`, and
starts `tenko serve` with a temporary data directory and a file KEK on `127.0.0.1`. It waits
for `tenko health --ca-file` to report ready, then stops the server with SIGTERM and requires
exit status 0. The image and release jobs wait for both smoke runs, so a binary that does not
start on those distributions is never published.

| Artifact | Name | Notes |
|---|---|---|
| Linux binary | `tenko-<version>-linux-x86_64` | Static, built for musl |
| Windows binary | `tenko-<version>-windows-x86_64.exe` | |
| Windows installer | `tenko-<version>-windows-x86_64.msi` | Built from the signed binary, signed (with a certificate) and smoke-tested by the jobs `msi`, `sign-msi` and `msi-smoke`; `deploy/windows/README.md` |
| Container image | `ghcr.io/linkztream/tenko:<version>` | Built from the released Linux binary on a base pinned by digest; pushed by digest after the security round and the attestations, tagged when the release is published. The tag `latest` moves only for releases without a pre-release part |
| Installers | `install.sh`, `tenko-proxmox.sh` | The Linux installer and the Proxmox script of this tag; `tenko-proxmox.sh` carries the tag and the SHA-256 of each file its one-command form fetches (`deploy/proxmox/release-files.sh`) |
| Proxmox files | `tenko-proxmox-common.sh`, `tenko-proxmox-host.sh`, `tenko-proxmox-container.sh`, `tenko-proxmox-install.sh` | The libraries and the container script that `tenko-proxmox.sh` fetches from this release and runs only when each has its pinned SHA-256 |
| SBOMs | `tenko-<version>-linux-x86_64.cdx.json`, `tenko-<version>-windows-x86_64.cdx.json`, `tenko-<version>-ui.cdx.json`, `tenko-<version>-image.cdx.json` | CycloneDX JSON; not in `releases.json` |
| Checksums | `SHA256SUMS` | `sha256sum` format, one line per binary, installer package, installer script, Proxmox file and SBOM of this release, and one for `releases.json` |
| Manifest | `releases.json` | Section 6.3 |

From the release after 0.0.10 on, a release also carries an SBOM in CycloneDX JSON for
the Linux binary and the Windows binary (their crates, from `Cargo.lock`), for the web UI
that both embed (its production dependencies, from `ui/package-lock.json`) and for the
container image, and attestations that are no files: a SLSA build provenance attestation
for every file of the release and for the image digest, and an SBOM attestation that binds
each SBOM to its binary or the image, all made by the job `attest` of the release workflow
and stored with the repository (the image's also in the registry). An operator checks any
downloaded file with `gh attestation verify <file> --repo linkztream/tenko`; `SECURITY.md`,
"Verifying a release", gives the commands for the image and the SBOMs and what the
attestations do not prove.

The manifest names each binary by `<base-url>/<file name>`, where the base URL is the
download URL of the release, `https://github.com/linkztream/tenko/releases/download/v<version>`.
The manifest of a release lists that release and, from the previous manifest, every earlier
release whose files and digests still match the `SHA256SUMS` that release published (an
entry that does not match is dropped, with a warning in the release log). Nothing else of an
earlier entry is taken from the previous manifest, which is a file that whoever can write
the releases can replace: its date, notes, security flag and action come from that version's
section of the changelog being released, its image must be the repository's image with its
own version, its data-directory format no greater than the new release's, and fields the
manifest's schema does not know are left out; an entry whose version has no section in the
changelog is dropped. The address
`https://github.com/linkztream/tenko/releases/latest/download/releases.json`
therefore serves the manifest of the release that GitHub marks as the latest, with the
notes of all earlier releases.

### 6.3 The manifest

`releases.json` is JSON of schema 1. An installation treats it as untrusted input: it bounds
the size to 1 MiB, rejects an unknown schema or project, and validates every field before
anything else sees it. Unknown fields are ignored, so a newer manifest of the same schema
still parses. A manifest with a newer schema number is refused with a message that says it
was written for a newer Tenko.

```json
{
  "schema": 1,
  "project": "tenko",
  "releases": [
    {
      "version": "0.2.0",
      "date": "2026-10-09",
      "notes": "### Added\n\n- An entry.",
      "security": false,
      "requires_action": false,
      "format": 1,
      "assets": [
        {
          "platform": "linux-x86_64",
          "name": "tenko-0.2.0-linux-x86_64",
          "url": "https://github.com/linkztream/tenko/releases/download/v0.2.0/tenko-0.2.0-linux-x86_64",
          "sha256": "<64 lowercase hexadecimal digits>",
          "size": 12345678
        }
      ],
      "image": "ghcr.io/linkztream/tenko:0.2.0"
    }
  ]
}
```

The manifest:

| Field | Type | Rule |
|---|---|---|
| `schema` | number | Must be 1 |
| `project` | string | Must be `tenko` |
| `releases` | array | At most 1,000 releases with unique versions; the reader sorts them newest first |

A release:

| Field | Type | Rule |
|---|---|---|
| `version` | string | SemVer without a leading `v` |
| `date` | string | `YYYY-MM-DD` |
| `notes` | string | Markdown: the changelog section of the version; installations accept at most 64 KiB, and the release run writes at most 48 KiB (below) |
| `security` | boolean | True when the changelog section has a non-blank `### Security` subsection; default false |
| `requires_action` | boolean | True when it has a non-blank `### Action required` subsection; default false |
| `action` | string | Markdown: what the operator must do. Required when `requires_action` is true; installations accept at most 16 KiB, and the release run writes at most 12 KiB, shortened as the notes are |
| `format` | number | The data-directory format the release writes; optional, at least 1 |
| `assets` | array | The downloadable files, at most one per platform |
| `image` | string | The container image reference of the release; optional |

An asset:

| Field | Type | Rule |
|---|---|---|
| `platform` | string | `<os>-<arch>` in lower case, such as `linux-x86_64` |
| `name` | string | A plain file name of at most 200 characters, without separators, `..`, control characters or a leading dot |
| `url` | string | An absolute `http` or `https` URL, or a URL relative to the manifest's own URL; at most 2,048 characters |
| `sha256` | string | 64 lowercase hexadecimal digits |
| `size` | number | Bytes; from 1 to 512 MiB |
| `signature` | string | Reserved for signed releases (API-19); not checked yet |

The release run (`scripts/release-manifest.mjs`) keeps every text and the whole manifest a
quarter below what installations accept, so that a manifest never stops the update notices
of installed versions: the notes of a release at most 48 KiB, its action at most 12 KiB, the
manifest at most 768 KiB. Longer notes are shortened in stages, each only when the ones
before are not enough, and the result always fits:

1. entries that are neither under `### Security` nor say "Action required" are left out,
   whole, from the end of the heading that holds the most of them;
2. the entries under `### Security` are shown as their first sentence (it ends at the first
   period followed by a space and a capital letter, or by the end, outside code and
   parentheses; an entry without one within 600 bytes stays whole);
3. entries under `### Security` are left out, from the end of the heading that holds the most;
4. the entries under `### Action required` and those that say "Action required" are shown as
   their first sentence;
5. those are left out, the same way;
6. only the closing line remains.

Every `### ` heading stays; a heading whose entries were left out says how many, and how many
of them require an action, as `- (and 4 entries more in the full notes, 1 of them with an
action required)`. A closing line says how many entries are shown, which are in short form and
how many with an action required are not shown, and links the full notes: `CHANGELOG.md` at
the release's tag. The action text is shortened the same way to 12 KiB.

When the manifest would exceed 768 KiB, the notes of the oldest releases are reduced first,
oldest first, to their essential entries, then to their closing line. Only a manifest whose
files alone do not fit stops the run. The run's log has a line for every text it shortened,
with the sizes before and after and the stages that applied.

A release may also have `installers`: packages that install the product, today the Windows
MSI. An installer has the fields of an asset plus `kind` (`msi`); its file is named
`tenko-<version>-<platform>.<kind>` and is listed in `SHA256SUMS` like the binaries.
Installers are kept apart from `assets` because an installation that updates itself
downloads the binary of its platform and never an installer, and a reader of schema 1 ignores
the key. A release without installers has no `installers` key.

### 6.4 The changelog rule

`CHANGELOG.md` follows Keep a Changelog 1.1.0 with Semantic Versioning, plus one addition:
a subsection `### Action required` under a release lists what an administrator must do
before or after upgrading to it. The other subsections are `### Added`, `### Changed`,
`### Deprecated`, `### Removed`, `### Fixed` and `### Security`. The notes of a release in the
manifest are its changelog section, and the two flags `security` and `requires_action` come
from the two subsections of those names. The grammar is in `scripts/README.md`; a second
parser in Rust (`crates/tenko-api/src/dto/release.rs`) reads the same file at runtime for the
"what's new" notes (section 8.2).

Every change to `crates/**` or `ui/src/**` must come with an entry under `## [Unreleased]`.
The CI job `changelog` runs `node scripts/changelog.mjs check --base <base>` and fails when a
product path changed and the Unreleased section did not. Tests, fixtures and generated
files do not count as product paths. A pull request that changes nothing a user can see
carries the label `no-changelog`, which skips the job; that is the only override. A change
that raises the data-directory format also needs an entry that says so (section 4.2).

### 6.5 Verifying a download by hand

Compare the SHA-256 of a downloaded file with `SHA256SUMS` before installing it. On Linux,
with both files in one directory:

```
sha256sum --check --ignore-missing SHA256SUMS
```

On Windows, in PowerShell:

```
Get-FileHash .\tenko-0.2.0-windows-x86_64.exe -Algorithm SHA256
Select-String tenko-0.2.0-windows-x86_64.exe .\SHA256SUMS
```

The two digests must be equal. A checksum that arrives from the same place as the file
shows that the file is whole and is the one the publisher listed. It does not show that the
publisher is who it claims to be; that is what signing is for (section 6.6).

### 6.6 Signing

Releases are not signed yet. A signature that a node checks before it installs (API-19) and
Authenticode for the Windows binary are still to come. Since the release after 0.0.10 every
release carries SBOMs and Sigstore-backed build provenance attestations (section 6.2); they
show which workflow built a file, not that the owner released it, and a node does not check
them (`SECURITY.md`, "Verifying a release"). The release workflow already signs
the Windows binary and the MSI with Authenticode once a certificate is configured
(`deploy/windows/README.md`, "Signing and SmartScreen"); until then they ship unsigned. The manifest field `signature` is
reserved for it. The build feature `release-signatures` already wires the check into the
install job and is off. With the feature on, every install is refused with
`update.signature_unverified` until signing exists, so a release build must not enable it
before API-19 delivers.

## 7 Manual upgrade and rollback

This section is the operator's procedure (OPS-23) for moving one node to a new version by
hand and for going back. It applies to every installation, with or without the layout of
section 9, and to installations that cannot or must not install from the UI. The steps are
the same on every platform:

| Step | What | Why |
|---|---|---|
| 1 | Read the release notes and get the files | An action may be required; the file must be the published one |
| 2 | Stop the server | The files of an open store are not consistent, so they cannot be copied or checked |
| 3 | Back up (on Windows before step 2: the running service writes the backup) | The way back if everything else fails |
| 4 | Check with the new binary | Finds a refusal or a failing migration while nothing has changed |
| 5 | Switch to the new binary | The only step that changes what runs |
| 6 | Start | A needed migration runs now |
| 7 | Verify | Version, data format and readiness |

### 7.1 Before you start

- Read the changelog sections of every release between the running version and the target,
  with `### Action required` and `### Security` first. The UI shows the same notes on the
  page `/updates` while a manifest is known. The running version is in the status bar of the
  UI and is printed by `tenko health --live`; `tenko --version` prints the version of the
  executable you run in the shell, which on a Linux node is the version the service runs
  when you start it through `/opt/tenko/cli/tenko` (section 9.2). Root does not run `tenko`
  on a node: the commands of this chapter run the copy of the release that root stages and
  owns, run it as the service account, or run the node's command line as a member of the
  group `tenko-cli` (section 9.2 has the command).
- A binary migrates from any older format as long as every step exists. When one is
  missing the check says `upgrade.migration_missing`; upgrade through the intermediate
  release it names. The actions of the skipped releases still apply.
- The controller is down from step 2 to step 6. The API and the web UI are unavailable in
  that time. The data-plane roles of later phases keep serving from their local copies
  (OPS-02).
- This procedure is for one node. A controller cluster is upgraded one member at a time, as
  in section 7.7.
- Update only while the clock is not held (the findings `sys.clock.jumped` and
  `sys.clock.held`; on a node without the controller role, the log). Check the host's time and
  confirm the clock, or let the wait end. A node without the controller role has no confirm:
  on Linux, root ends a hold that needs a person as [cluster.md](cluster.md) section 12.8
  says; on Windows this version offers no way to end one, so update anyway: the hold stays
  over the update. When an update fails and switches back by itself, nobody can do this
  first. A node that is updated in a hold counts the time it ran since it last trusted the
  clock once more; if that passes a day, the hold then needs a person. A hold that needs a
  person stays so, unless the clock was set back during it.
- Before you go back to version 0.0.13 or older, close the access lists for dynamic updates
  and see that no takeover waits for its way back. Section 7.6, **Back to 0.0.13 or older**,
  says how and why.
- Before you go back to version 0.0.13 or older while the finding `sys.clock.held` stands,
  check the host's time and confirm the clock. Versions 0.0.12 and 0.0.13 keep a hold for a
  person when they start, and wait at least as long as was left. They cannot read a hold with
  the reason `unreadable` and start with a trusted clock: confirm such a hold first. Let a
  wait end first too, because they can keep another client's address for a shorter time. On a
  node without the controller role, root ends the hold first on Linux; on Windows, set the
  host's time right before you go back.
- Before you take a controller cluster back to version 0.0.19 or older, settle the changes that
  were queued on a cut-off controller, as section 4.1 says.
- Versions before 0.0.12 have no clock guard and leave `clock.json` in the data directory
  untouched. After a time on such a version, the next start of a newer one counts that time
  as time stopped, although the node ran. The node waits as long before it expires leases
  and removes old records, and its log says so; over a day, a finding shows it and a person
  must confirm the clock.
- Do not upgrade or downgrade while a DHCP takeover window is open (MIGRATION.md): the
  window's notice was checked by the running version, and its jobs wait on this node. Cancel
  the window first (`POST /api/v1/jobs/{id}/cancel` for each of its jobs, or the takeover
  script's cancel) and wait until no job of kind `migrate.takeover`, `migrate.takeover.revert`
  or `migrate.takeover.restore` is open (`GET /api/v1/jobs`). A job that rolls back and meets
  a step without compensation waits for a person without a deadline, and a cancel does
  nothing then: complete its manual undo steps on the Jobs page, or with
  `POST /api/v1/jobs/{id}/steps/{index}/complete`. An install from the UI refuses while one is open (section 8.4);
  this procedure, a package and the Windows installer do not check, so the order is yours.
  After a revert that failed or was canceled, do what section 4.1 says before a downgrade.

### 7.2 What to back up

The way to back up an installation is `tenko backup create`, described in
[backup.md](backup.md): section 1 says what a backup holds, section 3 how backups are
written, section 6 how one is restored and section 7 what changes for a cluster. Take one
before every upgrade. The copy that `tenko serve` makes before a migration (section 3.4)
does not replace it.

On Linux and in a container, where the node is stopped anyway, a copy of the files is an
alternative. It consists of two parts that must be kept in different places, because
together they open the vault.

1. **The data directory**, copied while the server is stopped: `store/` with the format
   marker, `kek/` where it is used, `tls/`, `updates/` and `upgrade-backups/`. A copy of
   the files of a running store is not consistent.
2. **The key-encryption key.** Where it lives depends on the provider:

| Installation | The key | What to keep |
|---|---|---|
| Linux, the shipped unit | `/etc/tenko/kek.cred`, an encrypted credential bound to the host, read through the `systemd_credential` provider | The offline copy of the key (64 hexadecimal digits) made at install, and `/etc/tenko`. A copy of the files opens on another host only after `systemd-creds encrypt` was run there with the same key. A backup file does not need the old key: the new host seals the backup's keys with its own ([backup.md](backup.md) section 6). |
| Windows, the default provider | Key files in `<data_dir>\kek`, sealed with DPAPI to the service account | Nothing: the backup carries the keys, and the files open only under the same account on the same machine (`deploy/windows/README.md`). |
| Containers | A Docker secret, `TENKO_KEK__PATH` | The source of the secret. It is not on the data volume. |

A restored data directory without its key cannot open its secrets. Keep the copy of the
key, and the data backup, off the host that is being upgraded.

### 7.3 Linux with systemd

The commands are for the shipped unit, the data directory `/var/lib/tenko` and the
configuration `/etc/tenko/tenko.toml`. Run them as root. Root stages a copy of the new
release in step 1 and owns it; the service account runs that copy, and everything that reads
or writes the data directory (steps 4, 5 and 7). The new version is 0.2.0 and the running
one is 0.1.0. The installer does the same work (see the end of this section).

**1. Get the files and verify them.**

```
curl -fLO https://github.com/linkztream/tenko/releases/download/v0.2.0/tenko-0.2.0-linux-x86_64
curl -fLO https://github.com/linkztream/tenko/releases/download/v0.2.0/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
d="$(mktemp -d)" && chmod 0711 "$d" && install -m 0755 tenko-0.2.0-linux-x86_64 "$d/tenko"
```

The staged file `$d/tenko` lies in a directory that only root may write and the service
account may pass, so the account cannot change it between the check and the switch. It
replaces nothing. The Linux binary is static, so it runs on any distribution that the unit supports.

**2. Stop.**

```
systemctl stop tenko
```

**3. Back up.** Copy the stopped data directory, and make sure the offline copy of the key
exists (section 7.2). The copy goes into a directory that only root can write, not into the
one of Tenko's own backups. It belongs to the service account, so root never copies into it
again: every run makes a copy with a new name.

```
install -d -m 0711 /srv/upgrade
copy="/srv/upgrade/tenko-$(date +%Y%m%d-%H%M%S)"
cp -a /var/lib/tenko "$copy"
cp -a /etc/tenko/tenko.toml "$copy.toml"
```

**4. Check with the new binary.** Run it as the service account, so that nothing it
creates in the data directory belongs to root, and name the data directory: the unit sets
`TENKO_DATA_DIR`, a shell does not. A process of the service account runs in a session of
its own, detached from root's terminal (`setsid`), with `/dev/null` as its standard input,
a clean environment (`env -i` in front of `setsid` keeps root's environment, a `TENKO_TOKEN`
included, from every process of the account) and its output read from a file or through a
filter, never shown to the terminal directly. The
same holds for every command run as the account from root's prompt in this document ([ADR
0023](adr/0023-no-root-after-installation.md), I1 and I2, and [ADR
0041](adr/0041-installer-clients-as-the-account.md)).

```
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u tenko -- "$d/tenko" upgrade check \
  --config /etc/tenko/tenko.toml --data-dir /var/lib/tenko </dev/null >/root/upgrade-check.txt 2>&1
echo "exit status $?"
tr -cd '\n[:print:]' </root/upgrade-check.txt
```

Status 0 and 10 mean go on (section 5.3). Anything else means stop: read the message,
and do not start the new version. Status 11 with `upgrade.format_newer` means that the
directory is newer than this binary; status 1 with `upgrade.in_use` means that a server
still has the store open. Add `--json` for a report that a script can read, and
`--work-dir` when the data volume lacks the free space for a copy of the store.

To keep the downtime short on a large store, start the old version again after step 3, run
the check against the backup copy (`--data-dir "$copy"`, with any configuration that names
the same `node.id`), and then repeat steps 2 and 3 for the switch.

**5. Switch.** `tenko upgrade layout` run by the new binary copies it to
`/var/lib/tenko/updates/0.2.0/tenko`, points `previous` at the version that ran and `current`
at the new one. The shipped unit runs from the layout, so this is the whole switch:

```
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u tenko -- "$d/tenko" upgrade layout \
  --data-dir /var/lib/tenko </dev/null >/root/upgrade-layout.txt 2>&1
tr -cd '\n[:print:]' </root/upgrade-layout.txt
```

```
switched the layout from 0.1.0 to this binary, 0.2.0
run: /var/lib/tenko/updates/current/tenko
```

The previous version stays in the layout, which keeps the rollback a matter of moving one
link (section 7.6). A unit that does not run from the layout (an `ExecStart=` that names a
file elsewhere) is not supported: install the unit of this release (section 9.5).

**6. Start.**

```
systemctl start tenko
```

**7. Verify.**

```
systemctl status tenko | tr -cd '\n[:print:]'
journalctl -u tenko --since '10 minutes ago' | grep -E 'data format|migrat'
for live in --live ""; do
  env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin TENKO_CREDENTIALS=/nonexistent setsid -w runuser -u tenko -- \
    "$d/tenko" health $live --url https://ddi.example.org:8443 --ca-file /var/lib/tenko/tls/ca-root.pem \
    </dev/null 2>&1 | tr -cd '\n[:print:]' | head -n 20
done
rm -rf "$d"
```

`$d/tenko` is root's own copy of the release; the service account runs it, with the CA root
of its own directory, so root opens nothing there and parses no answer of the node, and
shows the output only through the filter. `env -i` in front of `setsid` keeps root's
environment, a `TENKO_TOKEN` included, from every process of the account. `rm -rf "$d"` deletes the copy
afterwards. A member of `tenko-cli` sees the same
version with `/opt/tenko/cli/tenko health --live …` and a CA root of its own (deploy/README.md,
"Configure and check").

- The service is active and has not restarted. A long migration does not make systemd give
  up the start: the server extends the start timeout while it runs (section 3.2).
- The log has the line `data format 2`, with `(migrated from format 1 in 1 step(s))` when
  a migration ran. A migration also leaves the audit record `sys.upgrade.migrate`.
- `tenko health --live` prints the new version, and `tenko health` reports the node as
  ready. The status bar of the UI shows the version too, and the first sign-in after the
  upgrade shows what is new.

Keep the copy until the new version has run for as long as you need to trust it; `ls
/srv/upgrade` shows its name. Then the account empties it, because what lies in it is the
account's, and root removes what is left:

```
cd /  # the account must be able to enter the directory that find starts in
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u tenko -- find /srv/upgrade/tenko-20261009-201455 -mindepth 1 -delete </dev/null 2>&1 | tr -cd '\n[:print:]'
rmdir /srv/upgrade/tenko-20261009-201455
rm /srv/upgrade/tenko-20261009-201455.toml
```

**The installer does steps 1, 2, 4, 5 and 6.** On a node installed with `deploy/install.sh`
(deploy/README.md, "Install in one command"), running the same command again with a newer
release, `--version 0.2.0` or `--binary tenko-0.2.0-linux-x86_64` is this procedure: it
verifies a download against `SHA256SUMS` (over HTTPS only), stops the unit, runs `tenko
upgrade check` with the new binary as the account `tenko` in a session of its own, without
root's terminal, and shows its report through a filter (0 and 10 go on; any other status
starts the running version again, changes nothing and ends with status 8), has the account run
`tenko upgrade layout` from the same copy, which switches the layout as in step 5, starts the
unit and waits for `tenko health`. It never touches the data directory, the key or
`tenko.toml`, and the same version changes nothing. Step 3, the backup, and step 7 stay
yours. In a Proxmox container `deploy/proxmox/ct/tenko.sh --update <ctid>` runs it there.

### 7.4 Windows service

On Windows nothing elevated reads, writes or runs anything under the data directory: the
commands of the layout's binary that work on the store refuse an elevated prompt there
(`exec.unsafe_owner`, ADR 0023 item 11). The service does the upgrade itself, as its account
`NT SERVICE\tenko`, from the installer's file in `C:\Program Files\Tenko`, which only
Administrators and SYSTEM can write.

**With the MSI.** An installation from the MSI upgrades with the MSI of the new release:
`msiexec /i tenko-0.3.0-windows-x86_64.msi /qn /l*v tenko-upgrade.log` in an elevated prompt,
after the backup of step 2 below. The installer stops the service, replaces
`C:\Program Files\Tenko\tenko.exe` and starts the service; it does nothing in the data
directory. At that start the running version asks the new file for its version and, when it
is newer, runs the store check with it on a copy of the closed store (the check of
section 5), copies it into the layout, points `previous` and `current`, and restarts into it;
the new version runs on probation (section 8.6) and migrates the data format at its first
start (section 3.2). A file whose version refuses the store is not adopted: the old version
keeps running, and `tenko service start` fails with the reason. The details are in
`deploy/windows/README.md`, "Upgrade".

**By hand.** A service installed with `tenko service install` names its installer's file
with `--payload` (`sc.exe qc tenko` shows it). Stage the new release there and start the
service; it does the rest as after an MSI upgrade. In an elevated PowerShell, with the
service `tenko`, the data directory `C:\ProgramData\Tenko` and the file
`C:\Program Files\Tenko\tenko.exe`:

**1. Get the files and verify them.** Download `tenko-0.2.0-windows-x86_64.exe` and
`SHA256SUMS` from the release and compare the checksum (section 6.5).

**2. Back up and stop.** The backup goes to the target directory of the backup settings. Its
default lies in the data directory, where an elevated prompt fetches nothing, so set another
one on the Backup page before the first backup. This makes one that the service can write
and you can read:

```
New-Item -ItemType Directory D:\TenkoBackup
icacls D:\TenkoBackup /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "NT SERVICE\tenko:(OI)(CI)M" "$(whoami):(OI)(CI)RX"
```

The running service writes the backup, with **Back up now** on the Backup page or with the
first command here ([backup.md](backup.md) section 3), which prints the name of the file.
Without a recipient in the backup settings, add `--passphrase-file FILE`.

```
tenko backup create --url https://ddi.example.org:8443 --ca-file ca-root.pem --user admin
tenko service stop
```

Keep the file, and the passphrase or key file that opens it, off this host. Tenko on Windows
cannot restore it yet: read in section 7.6, **Windows**, what the way back is before you go on.

**3. Stage the file and start.**

```
Copy-Item .\tenko-0.2.0-windows-x86_64.exe "C:\Program Files\Tenko\tenko.exe"
tenko service start
```

`tenko service start` waits through the restart into the new version and prints `the
service runs version 0.2.0`. When the new version refuses the store it fails with exit
status 11 and `did not adopt this binary`; the Application log (source `tenko`) has the
reason, and the old version keeps running.

**4. Verify.**

```
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'tenko' } |
    ForEach-Object { "$($_.TimeCreated) $($_.Properties.Value)" } |
    Select-String "adopted the installer's file" | Select-Object -First 1
tenko health --live --url https://ddi.example.org:8443 --ca-file ca-root.pem
sc.exe query tenko
```

The newest event `adopted the installer's file`, whose `migrations` counts the steps of the
data format, the version printed by `tenko health --live`, and the service state RUNNING are
the evidence, as on Linux (section 7.3). `ca-root.pem` is your own copy of the CA root
([certificates.md](certificates.md)). `tenko` in these commands is the installer's file in
Program Files, which Administrators own.

Running `tenko upgrade check` or `tenko upgrade layout` by hand against the data directory,
as the service account, is not built for Windows yet ([ROADMAP.md](ROADMAP.md)); the
service runs the check for you at its start. A service registered with `--no-update-layout`
runs the executable it was registered with and installs nothing from the UI: install it
again with the layout (section 9.5).

### 7.5 Containers

The commands use the container `tenko`, the volume `tenko-data` and the image
`ghcr.io/linkztream/tenko`. Pin the version in the tag (`:0.2.0`), not `:latest`: a pinned
tag makes the rollback exact.

**1. Get the image.**

```
docker pull ghcr.io/linkztream/tenko:0.2.0
```

**2. Stop.** Allow 30 seconds; the default of 10 is too short for the store to close.

```
docker stop --time 30 tenko
```

**3. Back up.** Archive the volume with any image that has `tar`, and make sure the source
of the key secret is safe (section 7.2).

```
docker run --rm -v tenko-data:/data:ro -v "$PWD":/backup alpine:3 \
  tar czf /backup/tenko-data-20261009.tgz -C /data .
```

**4. Check with the new image.** The image sets `TENKO_DATA_DIR`, so the check needs no
option. It runs as the image's user against the volume, and the volume needs free space for
the copy.

```
docker run --rm -v tenko-data:/var/lib/tenko --entrypoint /usr/local/bin/tenko \
  ghcr.io/linkztream/tenko:0.2.0 upgrade check
```

**5. Switch.** Create the container again from the new tag, with the options of the old
one (the published port, the key secret, the `TENKO_*` variables). The volume keeps the
data. With Compose, change the `image:` tag and run `docker compose up -d`.

```
docker rm tenko
docker run -d --name tenko -p 8443:8443 -v tenko-data:/var/lib/tenko \
  --stop-timeout 30 ghcr.io/linkztream/tenko:0.2.0
```

**6. Start.** `docker run -d` starts it. With Compose, `docker compose up -d` did.

**7. Verify.**

```
docker logs tenko 2>&1 | grep -E 'data format|migrat' | tr -cd '\n[:print:]'
docker inspect --format '{{.State.Health.Status}}' tenko
docker exec tenko /usr/local/bin/tenko health --live --url https://localhost:8443 --ca-file /var/lib/tenko/tls/ca-root.pem
```

The log line, the health status `healthy` and the version printed by `tenko health --live`
are the evidence, as on Linux (section 7.3).

### 7.6 Rolling back

Going back means running the previous binary again, and, when the new version changed the
format, giving it the store as it was before. First find out which case this is. Compare
the marker with the format the previous binary writes:

```
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u tenko -- head -n 1 /var/lib/tenko/store/format </dev/null 2>&1 | tr -cd '\n[:print:]'
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u tenko -- /var/lib/tenko/updates/0.1.0/tenko upgrade format </dev/null 2>&1 | tr -cd '\n[:print:]'
```

Both run as the service account, in the form of section 7.3: the first reads the marker in
its directory, the second runs the previous version, which belongs to that account. Root does
not run a binary of the layout, and the binary refuses it. On Windows, ask the format with the
previous release file you kept, which belongs to Administrators.

The marker line is `tenko-data-format N`. The log of the new version has the line
`migrated from format` and the directory `upgrade-backups` holds a copy named
`<UTC time>-format-<from>-to-<to>` when a migration ran.

| Situation | What to do |
|---|---|
| The format is the same | Switch back. The previous version opens the directory as it is. What the new version wrote stays; a field that the previous version does not know is dropped when it rewrites its record. |
| The format was raised | The previous binary refuses the directory (`upgrade.format_newer`, exit status 3). Switch back and restore the store from `upgrade-backups/<name>/store` or from your own backup. Changes made after the upgrade are lost. On a member of a controller cluster do not restore a copy (below). |
| The new version never became ready and the service manager gave up | Clear the failure state of the service manager first (section 9.7), then as above. |

**Back to 0.0.13 or older.** Do this before you switch back:

- Close the access lists for dynamic updates, as step 1 of section 7.8 says. The older versions let in again what 0.0.14 refuses ([dns.md](dns.md) section 13.2): in the zone of a Windows domain, every account that the lists let in can send whoever asks for the domain's Kerberos servers to a server of its own. Keep the lists closed while the old version runs. If an update switches back by itself (section 8.6), close them at once.
- Flip no zone to primary while the old version runs. A flip of 0.0.12 or 0.0.13 leaves names open to the accounts that are called like them. If you did, do step 4 of section 7.8 for that zone when 0.0.14 runs again ([dns.md](dns.md) section 10.15).
- Go back only when no job of kind `migrate.takeover`, `migrate.takeover.revert` or `migrate.takeover.restore` is open. After a revert that failed or was canceled and left the scopes off, finish the way back of the takeover first: the older version does not show that no server answers there (section 4.1).

**A local stop.** A version from before the local stop of a role ([cluster.md](cluster.md) section 13.6) does not read `/etc/tenko/local-stop`, or `local-stop` beside `tenko.toml` on Windows: after a rollback to such a version, and after the switch back of an update to it (section 8.6), a role root, or an administrator on Windows, stopped on the machine runs again. While the previous version is such a version, keep a node whose role must stay off down with `systemctl stop tenko` (on Windows `Stop-Service tenko`) instead of rolling back.

**A held clock.** The clock guard's file, `<data dir>/clock.json`, has one field that versions 0.0.12 and 0.0.13 do not know: `owed_ms`, the wait that is left in milliseconds (48 hours when only a person ends the hold). While what expires is held, `last_trusted_at` in the file is the time of the write minus that wait, so those versions wait at least as long as was left and keep a hold for a person when they start; they drop the field at their next write. The file is written at each change of a hold, every 10 seconds in a wait that ends by itself, and every minute otherwise. A version before 0.0.12 has no clock guard: it holds nothing, whatever the file says. After a rollback to 0.0.12 or 0.0.13, and after the switch back of an update to one of them (section 8.6), a hold with the reason `unreadable` is gone: the node starts with a trusted clock. Before a rollback, set the host's time right and confirm the clock. After a switch back, which happens without you, compare the host's time with another clock. If it is wrong, stop the service (`systemctl stop tenko`, on Windows `Stop-Service tenko`), set the time right and start the service. Then confirm the clock if Tenko asks for it. A node without the controller role has no confirm, and it shows a hold only in its log: section 7.1 says what to do there before a rollback, and [cluster.md](cluster.md) section 12.8 how a hold that needs a person ends there.

**Controller cluster.** Putting a store copy back is for a single controller only. Never put
`upgrade-backups/<name>/store`, or any other copy, back on one member of a cluster
([cluster.md](cluster.md) section 12.3). When the format is the same, switch the member's
binary back as below and leave its store alone. When the format was raised, the member
stays on the new binary. A controller whose binary does not know the stored format cannot
join (`cluster.join.format_newer`, section 3.7), so removing the member and joining it again
does not bring the previous version back. Going back with the format raised means going back
with the whole cluster, from a backup ([backup.md](backup.md) section 7; section 7.7).

**Linux.** The layout keeps the previous version in `updates/0.1.0`. Move the link back and,
if the format was raised, put the store back. The `mv -T` replaces the link in one step. Keep the failed
store for diagnosis.

```
systemctl stop tenko
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u tenko -- ln -sfn 0.1.0 /var/lib/tenko/updates/current.new </dev/null 2>&1 | tr -cd '\n[:print:]'
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u tenko -- mv -T /var/lib/tenko/updates/current.new /var/lib/tenko/updates/current </dev/null 2>&1 | tr -cd '\n[:print:]'
```

Only when the format was raised, put the store back:

```
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u tenko -- mv /var/lib/tenko/store /var/lib/tenko/store.failed-20261009 </dev/null 2>&1 | tr -cd '\n[:print:]'
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u tenko -- cp -a /var/lib/tenko/upgrade-backups/20261009T201502Z-format-1-to-2/store /var/lib/tenko/store </dev/null 2>&1 | tr -cd '\n[:print:]'
```

Then, in both cases, `systemctl start tenko`. Every change inside the data directory is made
by the service account, which owns it; root stops and starts the unit ([ADR
0023](adr/0023-no-root-after-installation.md), I2).

The copy in `upgrade-backups` was taken at the moment of the migration; the backup of step 3
holds the same data, and the account can read it: to use it, name its `store`
(`/srv/upgrade/tenko-20261009-201455/store`) in place of the one in `upgrade-backups`. A
copy made by the account keeps the account as the owner. The unit's start-up step moves no
version, so `current` stays where you put it (section 9.2).

**Windows.** A version that does not become ready is switched back by the service itself
(section 8.6). There is no other way back on the same node yet. A deliberate return to the
previous version, and the restore that goes with it after a migration, are actions of the
service from the web UI and the API (ADR 0023, items 5 and 6) that are not built
([ROADMAP.md](ROADMAP.md)); an elevated prompt changes nothing inside the data directory
(the commands of the layout's binary refuse it, `exec.unsafe_owner`); and the service adopts
no installer's file of an older version. Until they ship, stop the service and restore the
backup of section 7.4, step 2, on a new node on Linux or in a container
([backup.md](backup.md) section 6).

**Containers.** Run the previous tag. When the format was raised, restore the archive of step
3 into a new volume and mount that one; the failed volume stays for diagnosis.

```
docker stop --time 30 tenko
docker rm tenko

docker volume create tenko-data-restored
docker run --rm -v tenko-data-restored:/data -v "$PWD":/backup alpine:3 \
  tar xzf /backup/tenko-data-20261009.tgz -C /data

docker run -d --name tenko -p 8443:8443 -v tenko-data-restored:/var/lib/tenko \
  --stop-timeout 30 ghcr.io/linkztream/tenko:0.1.0
```

Leave out the volume block when the format was not raised, and mount `tenko-data` again.

After a rollback, verify as in step 7; on Linux, step 1 stages the file again that step 7
deleted. The log shows the previous version and its `data format`. Keep the failed store and
the output of `tenko upgrade check --json` of the new binary when you report the failure.

### 7.7 A controller cluster

A controller cluster is upgraded one member at a time, with the new binary installed by hand
on each member. The UI installs nothing on a cluster (section 8.10). The cluster keeps its
quorum and accepts writes during the whole procedure, because one member out of three is
down at a time. The data keeps its old format until the last member runs the new binary; the
leader then migrates it (section 3.7).

**Before the first member.**

1. Read the release notes (section 7.1) and stage the new binary on every member, as in
   section 7.3, step 1.
2. Run `tenko cluster upgrade-check` with the new binary (section 5.5). Exit status 0 means
   that the binary fits and prints the order. Status 11 means stop: the report names the
   reason, such as a Raft wire version that needs a planned stop of the whole cluster.
3. Make a backup (section 7.2, [backup.md](backup.md) section 7). A backup before the last
   voter is upgraded is the one that matters, because it is the rollback point after the
   migration (below).

**For each member, in the order of the report**: learners first, then the voters that follow,
the leader last.

1. For the leader only, run `tenko cluster step-down`. It answers when another voter leads.
   Then treat the old leader as a follower.
2. Stop the member: `systemctl stop tenko`.
3. Run `tenko upgrade check` with the new binary on that member's data directory, as in
   section 7.3, step 4. Statuses 0 and 10 mean go on.
4. Switch the layout (`tenko upgrade layout`, run by the new binary as the account), as in
   section 7.3, step 5.
5. Start the member: `systemctl start tenko`. When the new binary knows a newer data format,
   the member takes the copy of its store and logs that the migration waits (section 3.7).
6. Wait until `tenko cluster members` shows the member with its new `VERSION`, a `LAG` of 0
   or near it and a recent `CONTACT`, and until `tenko health` reports it ready. Only then
   go to the next member.

A cluster of three voters keeps its quorum of two while one member is down. On Windows, use
the commands of section 7.4 for the stop, the check, the switch and the start.

**After the last member.** The leader finds that every member's record lists the new format and
migrates, within about 10 seconds. Watch `GET /api/v1/system/status` on any member:
`data_format.pending` shrinks as members are upgraded, `blocked_by` empties when the last one
is done, and `pending` disappears when the migration has been committed; `stored` then equals
`binary`. The leader's audit log has the `sys.upgrade.migrate` records, and the warning
`upgrade.migration_blocked` goes away. Verify the version of every member with
`tenko cluster members`.

**Going back.**

- *Before the leader migrated* (`data_format.pending` is still there): the data has the old
  format. A member goes back by switching its link to the previous version, as in
  section 7.6, with no restore.
- *After the leader migrated*: an older binary on a member refuses the directory
  (`upgrade.format_newer`, section 3.3). The rollback point of a member is its own
  pre-migration copy, taken at its start with the new binary. That copy is never put back on
  one member ([cluster.md](cluster.md) section 12.3), and the cluster has meanwhile
  committed data in the new format, which it does not hold. Going back means restoring the
  whole cluster from a backup ([backup.md](backup.md) section 7). The changes made after
  the backup are lost.

This is why a backup before the last voter is upgraded is recommended.

### 7.8 The update to 0.0.14: zones that take dynamic updates

The notice of 0.0.14 has this in short ([CHANGELOG.md](../CHANGELOG.md), Action required).

**Seven steps, in this order. Steps 2 and 7 are for everybody, step 4 for whoever flipped a zone to primary in 0.0.12 or 0.0.13, with access lists or without.** The others are for you if the settings of a zone name an access list for updates, or did before; none does by default. Worst is the zone of a Windows domain with secure updates in 0.0.12 (its release candidates too) or 0.0.13: any account of the domain could send whoever asks for the domain's Kerberos servers to a server of its own. In a zone that 0.0.12 (from rc.8) or 0.0.13 flipped to primary, an account could also take the name that it is called like: `FILES$` could take `files`, which a person made. The update stops the first, not the second (a flipped zone stays open until you have done step 4), removes nothing that was written, and refuses some updates that worked until now. In the steps, a **protected name** starts with `wpad`, `isatap`, `autodiscover`, `lyncdiscover`, `enterpriseregistration`, `enterpriseenrollment` or a label of your own (**Protected names** in the zone's settings). A **sign-in name** starts with `_ldap`, `_kerberos`, `_kpasswd`, `_gc`, `DomainDnsZones` or `ForestDnsZones`, or stands at or below `_msdcs`. A zone **keeps owners** when it accepts secure updates (GSS-TSIG), and has the Windows ownership rules or the profile is Hardened: in practice the zones of a Windows domain.

1. **Now, before the update: let only your domain controllers, and programs that you trust, change names.** Each zone's settings, reverse zones too, name its access lists under **Dynamic updates**. Change the lists on the page (DNS, Access lists): the command line cannot write a Kerberos line and shows one as `any`. Note each line that you take out, for step 6. Let one person do this: a settings page that was open before can write the old lists back, after the update too until it is loaded again. What stands is answered meanwhile, and Tenko's own DHCP goes on. In a flipped zone you can find and take back names as soon as the lists are closed (`docs/dns.md` section 10.15).
   - If a list serves anything else, make a new one for updates. **Used by** names the zones of a list, but not whether their transfers use it too: look at the transfer settings of each.
   - Take out `any` and each address that is not a domain controller's. Keep a `key` line only for a program that you trust with the whole zone, and read step 5 for it before you update. Where a zone asks for no signature, every key that Tenko holds counts, from an address in the list. A list may end up empty: it lets nobody in.
   - In the zone of a Windows domain, put one line for each controller in place of the line for the whole realm: `kerberos CORP.EXAMPLE.TEST principal dc01$`. Do not write `dc*$`: a user may create a computer account with such a name. If every controller signs its updates, take their addresses out too and switch on **Require a TSIG key for updates** (the Lab profile never asks for a signature: there only the lists protect you).
   - Among the **Privileged groups** of such a zone must stand the group of the domain controllers (RID 516), also with the ownership rule `none`, and that of administrators who send signed updates themselves (`nsupdate -g`), for example Domain Admins (RID 512). Without them you write by hand, in Tenko, what step 5 refuses to every other account, and the sign-in names too. In any case write the NS records of a Samba controller by hand if it serves DNS itself and sends unsigned updates.
   - One way stays open: a Windows DHCP server on a domain controller signs as that controller until it has DNS credentials of its own. The closed lists let it in, and a device behind it can take a free name, `wpad` or `*` among them. So do not wait with the update.
2. **The update of every controller, for everybody: only while the clock is not held** (the findings `sys.clock.held` and `sys.clock.jumped`). Check the host's time and confirm the clock, or let the wait end.
   - A node without the controller role shows a hold in its log and has no confirm. On Linux, root ends a hold that needs a person as `docs/cluster.md` section 12.8 says. On Windows this version offers no way to end one, so update anyway: the hold stays over the update. `docs/upgrades.md` section 7.1 says what an update in a hold does.
   - After the update, a node that cannot read its `<data dir>/clock.json` is in a hold that needs a person: until it ends, the node keeps what has expired, creates no API token and accepts no approval of a takeover script. On Windows nobody may delete that file by hand.
3. **When every controller runs this version, first of all: find and remove what was written.** Look in every primary zone, also one that takes no updates now or came from Windows: on the page (Records), or with `tenko dns record list ZONE` (`--scope NAME` for other scopes, which the page does not show). Judge a record by what it says, not by its origin.
   - The types `NS`, `DNAME` and `DS` (`--type NS`). The NS set at the top (`@`) must name your servers only; every other NS must be a delegation that you know, with its server's right address. Keep an NS of the origin `ipam` (Tenko writes it in reverse zones for blocks smaller than a /24), and in a Windows domain's zone one at `_msdcs` or at a child domain that names the servers of that zone. If the names of the child domain stand in this zone itself, an NS or a DNAME at that domain's name, or at a name between it and the zone, is false.
   - The protected names and `*` (**Name starts with**, or `--name wpad` and `--name '*'`), at `*` a DHCID or TXT too. If a device got such a name through a DHCP server, rename the device first and then remove the record: otherwise its next lease writes it again. The record stays when the lease ends.
   - In the zone of a Windows domain and in its `_msdcs` zone, the whole list: a search for `_msdcs` does not find `gc._msdcs`. Every address, alias and SRV record at the top and at the sign-in names must lead to a controller of yours, and each controller's own address must be right. With `--json` you see the `key` of a program that wrote a record last. The **Owners** tab names the account that took any other name. If that is wrong, write the right record (**Take over** alone writes none), then release the name there: until then the account can add to it.
   - Remove what is false with **Take over**, if the page offers it, and **Delete the RRset**, or with `tenko dns record delete ZONE NAME TYPE --take-over` (one record of a set: `remove`, DATA after TYPE), name and type as the list shows them (a DS or a DHCID, shown as `TYPE49`, on the page only). Replace the set at the top: `tenko dns record replace ZONE @ NS ns1.example.test --ttl 3600 --take-over`. A name of the origin `transfer`: `docs/dns.md` section 10.7 first. If you deleted a controller's record, let the controller register it again: `nltest /dsregdns` and `ipconfig /registerdns` there. Then flush the caches of other resolvers and clients, which keep the false answer until its TTL ends.
4. **Then close each zone that 0.0.12 (from rc.8) or 0.0.13 flipped to primary**, reverse zones too, also one flipped back and forward again. The audit log has such a flip as `dns.zone.flip`. One that is secondary now has nothing to close: correct its names at its primary.
   - Read `docs/dns.md` section 10.15 first.
   - In Discovery, type `dns.zone.unclaimed` in the filter, open the finding of that zone and the list behind **Make names static**. Save the list with the command of that section, then confirm it. The list leaves out, without counting them, the dynamic records at the zone's own name, at the sign-in names and at wildcards; in an `_msdcs` zone that is every dynamic record. Judge those in step 3. In a zone that takes secure updates with the Windows ownership rules, a computer is then refused at a static name, its own too. So do not confirm it for a zone that was only imported from Windows, which the finding names while computers that you approved have not registered.
   - If the zone took secure updates since, names may have been taken. No finding shows it, and an owner called like the name proves nothing: the section says how to find and take back such names, which caches to flush and passwords to change, and what a zone flipped back or twice needs. The first five of its seven signs must be true before step 6.
5. **Decide for each DHCP server, device and program that is refused from now on.** A refused message changes none of its names, also when it only deletes such a record or sends it again. You see nothing before the next change, so act now.
   - A device behind a DHCP server that calls itself by a protected name or `*`: the server is refused that name, but for the two cases that follow. Rename the device, and look in the server's log if other names stop too.
   - **Still open after the update: a DHCP server that signs as a domain controller, or with another privileged account, can write a protected name for a device.** A device that calls itself `wpad` then hands out the proxy settings of your network. So look for protected names that you did not give out, now and from time to time, and treat them as in step 3 (`docs/dns.md` section 13.2).
   - **Also still open:** a server that neither marks its names with a DHCID nor asks whether they are free writes `*`, with a key in a zone that keeps no owners or with a privileged account in any zone. Let it drop `*` from its clients' names.
   - A server that registers its own address under a label of your own list is now refused in a zone without owners too, unsigned or with its account: write its record in Tenko, or take the label out of the list. In a zone whose own name starts with a protected label only you or a privileged account change the top.
   - A program (DNS as code, the ingress of a cluster, a certificate tool, a script) is refused a protected name that its account does not own; a wildcard, an NS, a DNAME or a DS without a TSIG key, and in a zone that keeps owners with a key too; and there, with a key, also the sign-in names and the top. Never put its account among the privileged groups: it could then change every name of the domain. Choose for each such record, by the steps in `docs/dns.md` section 13.9:
     1. **A TSIG key**, for a wildcard, an NS or a DS in a zone that keeps no owners, and for a DNAME only where the zone has no Kerberos settings either. Only for a program that you trust with the whole zone.
     2. **You keep the record**: the only way for a protected name, and in a zone that keeps owners for the sign-in names, the top, and the NS and DS of a delegation. Make it yours (`tenko dns record replace corp.example.test '*.apps' A 192.0.2.80 --ttl 300 --take-over`), release the name if the program's account owns it (step 3), and tell the program to leave it alone. Do not just take it out of its file: many programs then try to delete it, and are refused each time.
     3. **A zone of its own**, for a wildcard, a DNAME, or delegations below a name that the program has for itself, in a zone that keeps owners, and for a DNAME in every zone with Kerberos settings: `apps.corp.example.test` for `*.apps`. Every other program that writes at `apps` or below moves too, such as a certificate tool. Never give that zone the name of a delegation, a computer or a sign-in record.
     4. **A script** that writes a wildcard with `prereq nxdomain` is refused in every zone: leave the condition out.
   - A key in the zone of a Windows domain still changes the address of a controller that has not registered it itself: `docs/active-directory.md` section 4, "A program in the domain's zone".
6. **Put the access lists back.** The lines that you noted in step 1 can return, the realm's line too: without it no other computer of the domain registers. Never put back `any` or a client network in the zone of a Windows domain: an unsigned computer there still changes the sign-in names. The line of a program returns when you have done step 5 for it. In a zone that keeps owners any account can take a name that a key writes (`docs/dns.md` section 13.9).
7. **Before you go back to 0.0.12 or 0.0.13, for everybody.** Those versions let in again what this one refuses, so close the access lists first, as in step 1, and flip no zone while they run (`docs/upgrades.md` section 7.6). Then confirm a held clock or let its wait end. A node without the controller role has no confirm: on Linux, root ends the hold first; on Windows, set the host's time right before you go back (`docs/upgrades.md` section 7.1).

## 8 Updates from the UI

Updates from the UI (OPS-24) are the manual procedure of section 7 done by the server
itself: fetch and verify the file, dry-run the migrations, switch the `current` link, and
restart through the service manager, with an automatic way back. They exist for single-node
installations that run natively from the layout of section 9, and they are governed by the
security toggle TGL-23.

### 8.1 The check

The controller asks the release source a minute after it starts and then every
`updates.check_interval_hours` hours. A check is one HTTPS request for `updates.source_url`
with the headers `Accept: application/json` and `User-Agent: tenko/<version>`. It carries no
cookie, no identifier and no query, so the source learns the running version and the address
the request comes from, and nothing else. The answer is limited to 1 MiB and validated
(section 6.3). A manifest that differs from the stored one is stored in the table
`sys.update_manifest`; the UI hears of it as one event.

With the pre-release switch on, a check also asks for release candidates (section 8.13).
The check is off when TGL-23 has the check off, and when `updates.air_gapped` is true.
`POST /api/v1/system/updates/check` (administrators) asks the source at once; it answers
409 `update.check_off` when the check is off. The `[updates]` section of `tenko.toml`
(`deploy/tenko.example.toml`):

| Key | Default | Meaning |
|---|---|---|
| `source_url` | The project's `releases.json` | The manifest. An `https` URL; plain `http` is accepted for a loopback host only, for tests. It must lie inside `release_prefix` |
| `release_prefix` | The repository's release path, or the directory of `source_url` | The pinned release location (section 8.11): the URL prefix, with scheme, host, port and path, that the manifest, every release file and every redirect inside it must start with. For a source of the form `https://<host>/<owner>/<repo>/releases/latest/download/<file>` the default is `https://<host>/<owner>/<repo>/releases/`; for any other source (a mirror) the directory of `source_url`. A prefix without a final `/` gets one |
| `redirect_hosts` | `["release-assets.githubusercontent.com"]` while `source_url` is on `github.com`, otherwise none | Exact host names, no wildcard, that a response from inside the prefix may redirect to over HTTPS (section 8.11) |
| `air_gapped` | `false` | Never contact the release source: no check, no download (section 8.8) |
| `check_interval_hours` | `24` | Hours between two checks, 1 to 720 |
| `prereleases` | `true` | Whether the pre-release switch (TGL-45) may be used; `false` forbids pre-releases whatever the switch says (section 8.13) |
| `ready_timeout_secs` | `180` | Seconds a new version has to become ready, 30 to 3600 (section 8.6) |
| `keep_versions` | `2` | Versions kept in `<data_dir>/updates` besides the ones `current` and `previous` point at, 1 to 10; older ones are removed after a confirmed install |
| `container` | `false` | The server runs in a container (section 8.9); the image sets it |
| `image` | `ghcr.io/linkztream/tenko` | The image the pull command names |

Every key has an environment name: `TENKO_UPDATES__AIR_GAPPED`, `TENKO_UPDATES__SOURCE_URL`
and so on. These keys live in `tenko.toml` and the unit, which only root (on Windows an
administrator) can write: neither the service account nor the API can move the pinned release
location.

### 8.2 The notice and the release notes

When a release newer than the running version is in the stored manifest, administrators see
"update available" in the status bar, on a card on the dashboard, and on the page
`/updates`. The page lists the notes (Markdown) of every release between the running version
and the newest, newest first. A release with security fixes is marked, and a release that
requires an action is marked and shows the text of that action. Pre-releases appear only
under the rule of section 8.13.

The version in the status bar is a link to the page `/updates` for an administrator. The page
shows a "Release notes" link beside the running version and beside each release. The manifest
has no address for the notes, so the UI builds the address of the public release page,
`<repository>/releases/tag/v<version>`, from the configured `source_url` when that has the
form `https://<host>/<repository>/releases/latest/download/releases.json`; it opens in a new
tab. A source of another form (a mirror, a test server) shows no link, and neither does an
installation whose check is off and which has no manifest.

After an upgrade, a user's first sign-in shows "what's new": the notes of the versions
between the one the user saw last and the one that runs. The notes come from the changelog
compiled into the binary, and from the stored manifest for versions the changelog lacks. The
user's acknowledgment is recorded per user (`POST /api/v1/system/updates/whats-new/seen`).
A user with no recorded version, such as a new account, sees nothing.

### 8.3 TGL-23 per profile

TGL-23 decides whether the check runs and how a new version may be installed
([SECURITY-PROFILES.md](SECURITY-PROFILES.md)).

| Profile | Check | Install |
|---|---|---|
| Home | Daily | From the UI |
| Standard | Daily | From the UI after a fresh sign-in (step-up) |
| Hardened | Daily; the request carries the version string only | Only an uploaded and verified release file, after a fresh sign-in |
| Lab | Daily | From the UI |

Installing needs an administrator of the system in every profile. A step-up means that the
session signed in within the last 5 minutes; the UI asks for a fresh sign-in when it has
not. A personal API token cannot satisfy a step-up, so an install under
Standard or Hardened is done in the UI.

### 8.4 When an install is possible

The update status (`GET /api/v1/system/updates`) says, for an install from the source and
for an upload, whether it would start and why not. A refused install answers 409
`update.install_blocked` with the parameter `reason`.

| Reason | Applies to | Meaning and remedy |
|---|---|---|
| `container` | both | The server runs in a container. Pull the new image (section 8.9). |
| `cluster` | both | The store has more than one voter. The UI installs nothing on a cluster; upgrade the members by hand (section 7.7). |
| `layout_missing` | both | The process does not run from `<data_dir>/updates/current`. Set the layout up (section 9). |
| `unsupervised` | both | No service manager restarts the server after the switch. Run it under systemd or as a Windows service, or declare another supervisor with `TENKO_SUPERVISED=1` (section 9.4). |
| `in_progress` | both | An install is running, or it waits for its restart, its confirmation or the audit record of its outcome, or the attempt record cannot be read (section 8.6, which says how to repair a record that cannot be read). |
| `upload_only` | source | TGL-23 allows uploaded files only (Hardened). |
| `air_gapped` | source | `updates.air_gapped` is on. Upload the files (section 8.8). |
| `not_fetched` | source | No manifest was fetched from the release source yet; an uploaded one serves uploads only (section 8.8). Check for updates, or upload the release file. |
| `unsupported_platform` | source | No release of the fetched manifest has a file for this platform. Install by hand (section 7). |
| `no_asset` | source | The newest release has no file for this platform, although earlier ones had. |
| `up_to_date` | source | The running version is the newest one. |

An install or an upload of a pre-release that the rule of section 8.13 does not allow is
refused with 409 `update.prerelease_off`.

While a DHCP takeover, revert or restore job is open, an install and an upload are refused
before anything is written or read, with 409 `migrate.takeover.running`, the parameter
`reason` `update` and the open jobs in `jobs`; `GET /api/v1/system/updates` says `takeover`
in `from_source_blocked` and `upload_blocked` beforehand. The switch step asks again (section
8.5), so a window started while the job downloads fails the job instead. A security release
waits as long as the window: until its jobs end. A takeover job's time limit is 156,900
seconds, about 44 hours, counted from its first step. A job that rolls back and meets a step
without compensation does not end at that limit: the step becomes a manual undo task with no
deadline, the job waits for a person, and a cancel does nothing. To install at once, cancel
the window while its jobs wait; for a job that waits for a person, complete its manual undo
steps on the Jobs page, or with `POST /api/v1/jobs/{id}/steps/{index}/complete`. A restore
job ends on its own. Then install; a window can be started again afterwards. The other way
round, a takeover start that has a scope left to start is refused with the same code and
`reason` `update` from the switch until the restart, and while the new version is on
probation (section 8.6), so that no window runs across two versions.

### 8.5 The install job

An install is a job of kind `sys.update`, one at a time, with a limit of 60 minutes (90 with
the backup step). It is submitted by `POST /api/v1/system/updates/install` with the version,
after the TGL-23 checks (an administrator, step-up where required) and the rule of the
backup before an install (section 8.12). The job engine records every transition in the
audit log (section 8.7). The steps:

| Step | What it does | Time limit |
|---|---|---|
| `sys.update.backup` | Only when the request answered `backup: "run"`: writes a backup into the target directory, wrapped to the configured recipient, and records it with the reason `before_update` (section 8.12). A failed backup fails the step, and with it the job, before anything else ran. | 30 minutes |
| `sys.update.fetch` | Downloads the release file for this platform into `<data_dir>/updates/<version>/tenko.part`. The address must have the scheme, host and port of the source (section 8.11), and no more bytes are accepted than the manifest gives. Skipped for an uploaded file. | 30 minutes |
| `sys.update.verify` | Compares the size and the SHA-256 of the file with the manifest (and the signature when the feature `release-signatures` is on), marks it executable, renames it to `tenko` (`tenko.exe`) and writes the manifest entry beside it as `release.json`. A mismatch removes the file. | 5 minutes |
| `sys.update.check` | Runs the new binary and requires `tenko upgrade version` to print the version of the manifest. Then the running server copies its state from one read transaction to `<data_dir>/updates/check-<version>`, and the new binary runs `tenko upgrade check --disposable --json` on the copy, with `--config` and the running server's configuration file. A new binary that does not accept that file (exit status 3, for example a setting it renamed or removed) fails the step with `update.config_refused` (409), its message, and what to do: change the file so that both versions read it, then install again. The verdicts `current` and `migration_needed` pass; anything else, a verdict this version does not know included, fails the step with `update.check_refused` and the code and message of the report. The copy is removed. | 12 minutes |
| `sys.update.switch` | Refuses while a takeover, revert or restore job is open (section 8.4), under the lock that a takeover start holds; else writes the attempt record (state `restarting`), points `previous` at the running version and `current` at the new one. | 1 minute |

A failed step fails the job, and the job engine undoes the earlier steps: the downloaded
file and the version directory are removed, and `current` is pointed back if it had moved.
Until the switch, nothing that the running server uses has changed.

When the server restarts while the job runs (a reboot during the download, for example), the
job engine resumes the job on this node and the server that starts follows it again, so the
restart into the new version still happens when the job succeeds.

When the job succeeds, the server waits two seconds so that the last event reaches the UI,
and then asks for a restart. It stops gracefully, with open requests finished and the store
closed, and exits with status 12. The service manager starts the binary that `current` now
points at. The new version runs on probation (section 8.6).

### 8.6 Probation and the switch back

Every start of `tenko serve` reads the attempt record `<data_dir>/updates/attempt.json`
before it checks the data format (section 3.2). The new version is ready when the API
listens; the moment it is, the attempt is confirmed.

| Record | This binary | What happens |
|---|---|---|
| `restarting` | The new version, first start | Probation. A watchdog switches back unless the version becomes ready within `updates.ready_timeout_secs` (180 by default). The time the store step takes is not counted (the copy before a migration, the open and the migration): the dry run of the install job has shown that the migration passes, and under systemd the start timeout is extended while it runs (section 3.2). |
| `restarting` | The new version, the watchdog switched back during the start | The start stops before it copies the store, or before it migrates it when the switch back came while the copy ran, so the previous version finds the store at the format it reads; it exits with status 12. |
| `restarting` | The new version, a start step fails | It switches back at once and exits with status 12. |
| `restarting` | The new version, its configuration does not load | It switches back at once and exits with status 12 instead of 3, so the previous version, which read the file before, starts. The same holds when the roles, the runtime, the telemetry or the log cannot be set up before the record is read (reason `upgrade.start_failed`). When the configuration does not load, the data directory for the record comes from `TENKO_DATA_DIR` or `--data-dir`, as for the check against running a command over another account's files (the unit sets `TENKO_DATA_DIR`); without either the start ends with its status as before. |
| `restarting` | The new version, a second start | The first start did not confirm (the process crashed or was killed): it switches back at once. |
| `rolled_back`, with `restore` set | The previous version | It puts the pre-migration copy back before it opens the store (below). |
| `confirmed`, `failed`, `rolled_back` | Any | Nothing. The outcome is audited once. |

A switch back points `current` at the previous version and `previous` at the failed one,
records the state `rolled_back` and the reason, and stops with exit status 12 so that the
service manager starts the previous version. When the watchdog fires, it asks for a graceful
stop and ends the process with status 12 itself if that has not finished within 45 seconds.
The previous version may not know why the clock was held: check the host's time after a
switch back (section 7.6, "A held clock").

If the new version had migrated the store, it took a copy first (section 3.4) and wrote its
path into the attempt record. The record then asks the previous version to restore the
copy: before the previous version opens the store, it replaces `<data_dir>/store` with the
copy. The replaced store is kept as `<data_dir>/store.failed-<unix time>`. Data written by
the new version is lost, but a version that never became ready has no data from users. A
member of a controller cluster records no copy and restores none: its migration waits for
the leader, and its store holds what the other controllers wrote meanwhile.

When the confirmation cannot be written into the attempt record (a full or read-only disk,
or on Windows a program that holds the file open, such as an editor, a backup tool or a
virus scanner), the version stays confirmed in memory and the error is logged. The
probation's watchdog writes the confirmation again every 5 seconds, and only while the
record still says `restarting` for this attempt: any other record is left as it is and the
retries end. Until it is written:

- an install and an upload are refused with `in_progress` (section 8.4), as they are while
  the record cannot be read at all;
- a takeover start that has a scope left to start is refused with `reason` `update`, and its
  text names the full path of the record;
- a restart while the disk is still full or read-only does not start the server, because
  the start cannot write the record either; a restart in the few seconds after the disk is
  freed, before the retry wrote the record, counts as a second start of an unconfirmed
  version and goes back to the previous version and its copy of the store.

So free the disk, wait until such a takeover start or the updates page no longer reports the
update as in progress, and only then restart. The running server writes the audit record
`sys.update.confirm` of such an attempt within 5 seconds after the confirmation is on disk,
without a restart; until it is written, an install stays refused with `in_progress` (section
8.7).

The attempt record is JSON:

| Field | Meaning |
|---|---|
| `from`, `to` | The version before and the version installed |
| `state` | `installing` (the install job runs), `restarting` (the switch is done and the restart is under way or on probation), `confirmed`, `rolled_back` or `failed` (the job failed before the switch and nothing changed) |
| `at` | When the record reached this state |
| `job_id` | The install job |
| `reason` | A stable code for `failed` and `rolled_back`: `upgrade.not_ready` (the watchdog fired), `upgrade.not_confirmed` (a second start), or the code of the start step that failed |
| `deadline_secs` | The time the new version has to become ready |
| `starts` | How many times the new version has started |
| `backup` | The pre-migration copy taken by the new version, if any: the store copy made before a format migration, not the update job's own restore point, which is the backup with reason `before_update` (section 8.12) |
| `restore` | The previous version must restore `backup` before it opens the store |
| `reported` | The outcome has been written to the audit log |
| `schema` | 1. A record without it is schema 1 |

The previous version reads what the new one wrote after a switch back, so the record is a
format two versions share. Every released version ignores a key it does not know but refuses
to start on a `state` it does not know; a version therefore writes only the five states
above into a record an older version may read, and a new state raises `schema`. The record
of a switch back is always written at the schema of the version in `from`, with the restore
keys it knows. A version
reads a record with a state or a schema it does not know as nothing pending and logs a
warning; a record that is not JSON of this shape stops the start (exit status 4) and is never
guessed at.

An attempt in state `restarting` blocks further installs (`in_progress`) until it settles
and its outcome is audited. The UI shows the last attempt on the page `/updates`.

**When the attempt record cannot be read.** The record cannot be read when the service account has no right to read it, when on Windows
another program holds it open, or when it is no longer JSON of the shape above (a damaged
disk or a hand edit). Then an install and an upload are refused with `in_progress`, and the
updates page says that an update is in progress or that its record cannot be read. A takeover
start is refused with the full path and the error, and the next start of `tenko serve` stops
with the code `upgrade.attempt_unreadable` and the error.

When another program holds the file open, close that program; nothing is lost. On Windows
nothing else can be done by hand: an elevated prompt changes nothing in the data directory,
and the service adopts no installer's file while it cannot read the record. A server that
still runs does not start again once it stops, so take a backup first, and restore it as
section 7.6 says for Windows.

On Linux, when the file is damaged, or the service account has no right to it, the file goes
aside: the account owns the directory, so it can move also a file that it cannot read. First
make sure that no install job runs (the Jobs page shows no open job of kind `sys.update`)
and that no DHCP takeover is open (no open job of a takeover there, and no takeover window
that waits for its next step): while the service is stopped, this node answers no DHCP. Then
stop the service, move the file aside and start the service, as root; the service account
moves the file ([backup.md](backup.md) section 3):

```sh
systemctl stop tenko
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u tenko -- mv /var/lib/tenko/updates/attempt.json /var/lib/tenko/updates/attempt.json.damaged </dev/null 2>&1 | tr -cd '\n[:print:]'
systemctl start tenko
```

Without the record, the start finds nothing pending, and installs are possible again. What the
record held is lost:

- the last attempt on the updates page;
- an audit record `sys.update.confirm` or `sys.update.rollback` that was not written yet;
- a probation under way: the version that `current` points at runs without a watchdog and is
  not switched back;
- a restore that a switch back asked for: the previous version opens the store as it is. The
  copy taken before the migration stays in `<data_dir>/upgrade-backups` (section 3.4); put it
  back by hand if the store must return to it (section 7.6).

Keep the moved file until the node runs as it should; it shows what the record said.

The residual risk is a binary that passes the dry run but crashes in the service before it
can read the attempt record, for instance because the sandbox of the service blocks a
system call that the new version makes. It cannot switch itself back. The service manager
restarts it until it gives up:
systemd after five starts within 300 seconds (`StartLimitBurst=5`), the Windows service
after three restarts. The check step starts the new binary twice before the switch, which
makes this unlikely; if it happens, the recovery is a manual switch of the link (section
9.7).

### 8.7 Audit records

Every action of an update is attributable and recorded in the audit log, which is never off
(NEVER-02).

| Action | Written | Context |
|---|---|---|
| `sys.update.manifest` | When an administrator uploads a manifest that is stored (with a fresh sign-in where TGL-23 asks for one, as for an install) | The newest version in it |
| `sys.update.upload` | When an uploaded release file matched the manifest | `version`, `sha256`, the source address |
| `sys.update.install` | When an install is accepted, before its job is submitted; an install whose record cannot be written does not start | `version`, `from` (`source` or `upload`), `url` (from the source: the release file's URL, resolved), `sha256` (the digest the file must have), `backup` (`recent` with `backup_age_seconds`, `run`, or `skipped`), the source address; the actor is the administrator who decided |
| `sys.update.download` | When the fetch step of an install from the source has downloaded the release file; a download whose record cannot be written fails | `version`, `url` (the URL the manifest named), `final_url` (the URL the file came from after the redirects), `size`, `sha256` (of what arrived; the verify step compares it with the manifest), `job` |
| `sys.upgrade.migrate` | At start, for each migration step; in a controller cluster by the leader, once every member knows the format (section 3.7) | `from`, `to`, `summary`, `binary` |
| `cluster.member.announce` | After a start of a cluster member, when its member record changed | The version, protocol majors, Raft wire version and data formats of its binary (section 3.7) |
| `sys.update.confirm` | Once, by the new version, when the attempt is confirmed; when the confirmation could not be written at once, by the same process within 5 seconds after it is written (section 8.6) | `from`, `to`, `job` |
| `sys.update.rollback` | Once, by the previous version, after a switch back | `from`, `to`, `reason`, `job` |

The install job itself is a job of kind `sys.update` whose transitions are audited with the
principal that started it; its step kinds are those of section 8.5. A backup taken before an
install is also audited as `sys.backup.create` with the reason `before_update`
([backup.md](backup.md) section 10). A manifest that the
scheduled check fetched is stored without an audit record, because no person acted. A change
of the pre-release switch is a change of the security settings, `auth.settings.update` with
the field `TGL-45` and its old and new value.

### 8.8 Air-gapped installations

An installation that must not contact the internet sets `updates.air_gapped = true`. The
check is off, nothing is downloaded, and an install from the source is refused with
`air_gapped`. The Hardened profile also takes only uploaded files, whether the installation
is air-gapped or not. To update:

1. On a connected machine, download `releases.json`, `SHA256SUMS` and the release file for
   the platform, and verify the file (section 6.5).
2. In the UI, on the page `/updates`, upload `releases.json`
   (`PUT /api/v1/system/updates/manifest`), with a fresh sign-in where TGL-23 asks for one,
   as for an install. It is validated like a fetched manifest and audited as
   `sys.update.manifest`. The page then shows the notes.
3. Upload the release file for the version
   (`POST /api/v1/system/updates/upload?version=<version>`), with a fresh sign-in where
   TGL-23 asks for one. The body streams to disk, bounded by the size the manifest gives, and
   is verified against the manifest exactly as a download is; the upload is audited as
   `sys.update.upload`.
4. The install job runs without the fetch step: verify, check, switch (section 8.5).

The version must be in the uploaded manifest (or, when the upload lacks it, in the manifest
fetched from the release source) and newer than the running one, otherwise the upload is
refused with `update.version_unknown` or `update.not_newer`. A pre-release is accepted only
under the rule of section 8.13.

An uploaded manifest serves only installs of an uploaded file. It is stored in its own table,
`sys.update_manifest_uploaded`, and an install from the release source never reads it: that
install takes the file's URL and digest from the manifest fetched from the source only, and
is blocked with `not_fetched` while none was fetched. So a session that may not install
cannot decide what a later install downloads, and an upload never replaces what the source
said. A manifest that an earlier version stored as uploaded was accepted without that fresh
sign-in and decides nothing: upload it again.

### 8.9 Containers

A container is recognized by `updates.container = true`, which the image sets with
`TENKO_UPDATES__CONTAINER=true`, and by the marker files `/.dockerenv` and
`/run/.containerenv`. The UI does not install in a container. It shows the command that
pulls the newest image, for example `docker pull ghcr.io/linkztream/tenko:0.2.0` (the image
name is `updates.image`), and the notes as usual. The image is the unit of deployment, and a
binary swapped inside a container would be lost when the container is created again. Update
a container as in section 7.5.

### 8.10 Clusters

When the store has more than one voter, the UI shows the notice and the notes and installs
nothing (`cluster`). An install job on one member would switch a binary without knowing the
state of the others, and the order matters (OPS-24, S3-Q14). The members are upgraded by
hand, one at a time, as in section 7.7. The command `tenko cluster members` shows the
version of each member, and `tenko cluster upgrade-check` (section 5.5) prints the order.

A cluster runs two versions only while the upgrade is under way. The rules that make this
safe are these:

- **Order.** Learners first, then the voters that follow, the leader last after
  `tenko cluster step-down`. One member is down at a time, which keeps the quorum.
- **What the new binary must share with the old.** The Raft wire version and a protocol
  major. A change of the Raft wire is not rolling: it needs a planned stop of the whole
  cluster (R19). `tenko cluster upgrade-check` tests both.
- **The data format.** The cluster keeps the old format until every member runs a binary that
  knows the new one, and the leader migrates then (section 3.7). The members announce their
  binaries in their member records for this purpose.
- **The way back.** Until the leader migrates, a member goes back by switching its link.
  After it, the rollback point is the backup (section 7.7).

### 8.11 Why installing from the UI is acceptable (R17)

A network service that replaces its own binary is a supply-chain path (R17,
`docs/plans/phase-1-execution.md`). The design limits it in these ways:

- **A pinned source.** The manifest comes from `updates.source_url`, and with the
  pre-release switch on, the manifests of release candidates from inside the release prefix
  (section 8.13). A release file is
  downloaded only from an address inside the release prefix (`updates.release_prefix`:
  scheme, host, port and path, by default the repository's release path), whatever the
  manifest says; a file elsewhere, such as another repository on the same hosting site, is
  refused with `update.source_mismatch` before the install starts. The check parses every
  address with the URL type of the HTTP client (the WHATWG parser), not with a parser of its
  own, and refuses what two readers could take apart differently: credentials, a backslash
  and encoded separators. A mirror
  is configured explicitly: its `source_url`, and its `release_prefix` when its files are
  not beside the manifest. Redirects of the manifest and of the file are followed at most
  three times, never from `https` to plain `http`, and only to an address inside the prefix
  or on a host that `updates.redirect_hosts` names exactly; a listed host may send the client
  only back into the prefix or to another listed host. The default lists the object storage
  that the release hosting redirects its downloads to (`release-assets.githubusercontent.com`,
  observed on 2026-11-10). That host is trusted because the pinned origin itself issued the
  redirect over TLS, and the SHA-256 of the manifest decides whether what arrives is
  installed. The client sends no cookie, no `Referer` and no header but `User-Agent` and
  `Accept`, so nothing else crosses to another host. The manifest
  is bounded to 1 MiB and a file to the size the manifest gives, at most 512 MiB.
- **A checksum now, a signature later.** The size and the SHA-256 are verified before the
  file becomes executable. The checksum comes from the same origin as the file, so it
  shows that the file is whole and is the one listed; it does not protect against a
  compromised origin. Signatures arrive with API-19 (section 6.6). Until then the Hardened
  profile takes only files that an administrator uploaded after checking them through
  another channel.
- **An administrator with a fresh sign-in.** Installing, and uploading the manifest that an
  upload is checked against, need the right to administer the system, and under Standard
  and Hardened a step-up. An API token cannot satisfy it. An uploaded manifest never decides
  an install from the source (section 8.8).
- **A dry run before the switch.** The new binary must start, report the manifest's
  version, and migrate a copy of the real data.
- **An automatic way back.** A version that does not become ready is switched back, with
  its migration undone (section 8.6).
- **An audit trail.** Section 8.7: the install records the file's URL and digest, the
  download the URL the file finally came from and the digest of what arrived.

The price is that the service account can write the binaries it runs: the install is done
by the server, so the server must be able to put a new executable in place. Hardened
profiles and administrators who do not want this keep the old layout, where the account
cannot write its own binary, and update by hand as in section 7.

### 8.12 The backup before an install

A backup is the restore point of an update ([ADR 0023](adr/0023-no-root-after-installation.md)):
if the new version changes the data and something goes wrong, the way back is that backup.
So every install, from the source or from an uploaded file, answers whether to take one
first. The limit below is one constant of the server (`BACKUP_MAX_AGE_SECS`, one hour); the
UI reads it from the update status and never keeps its own.

| The request says | What happens |
|---|---|
| Nothing | The install starts when the newest good backup of any controller is younger than one hour. Otherwise it is refused with 409 `update.backup_required`, parameters `max_age_seconds` (3600) and `age_seconds` (when there is a good backup). |
| `backup: "run"` | The job's first step `sys.update.backup` takes a backup, wrapped to the configured recipient, and the install continues only once it is recorded good; a failed backup fails the job before anything changed. Without a recipient in the backup settings the request is refused with 422 `backup.key.missing`: the job cannot carry a passphrase, so take that backup with a passphrase through `POST /api/v1/system/backups` first. |
| `backup: "skip"` | The install starts without a backup. The audit record `sys.update.install` says `backup: skipped`, and its actor is the administrator who decided. The Hardened profile refuses it with 409 `update.backup_required`, parameter `skip_allowed: false` (TGL-37 in [SECURITY-PROFILES.md](SECURITY-PROFILES.md)). |

`POST /api/v1/system/updates/install` takes the answer as the field `backup` of the body,
`POST /api/v1/system/updates/upload` as the query parameter `backup`
(`?version=0.2.0&backup=skip`); both are checked before anything is downloaded or a byte
of an upload is read, and after the step-up of TGL-23, which stays as it was.
`GET /api/v1/system/updates` reports `install.backup`: the newest good backup's
`age_seconds`, `max_age_seconds`, whether `skip` is allowed (`skip_allowed`) and whether a
recipient is configured (`recipient`).

In the UI the confirmation before an install or an upload does the same:

- When a good backup is younger than the limit, the dialog says how old it is ("Backed up
  12 min ago.") and installs without asking.
- Otherwise it asks "Are you sure you do not want a backup first?", says how old the newest
  backup is (or that there is none), and offers **Backup now**, the default and focused
  button, and **No, don't back up**. Under Hardened only Backup now is offered, with the
  reason.
- Backup now writes the backup through `POST /api/v1/system/backups` with
  `before_update: <version>` and shows it running; without a recipient the dialog first asks
  for a passphrase, typed twice. The install starts only when the backup is recorded good. A
  failed backup shows its error and offers the two choices again. Like every backup it needs
  a sign-in within the last five minutes ([backup.md](backup.md) section 9), so under Home
  and Lab, where the install itself needs no step-up, an older session is asked to sign in
  again first.
- No, don't back up installs with `backup: "skip"`.
- The Updates page shows the newest good backup's age next to the install and the upload
  buttons ("No backup yet." when there is none), with a link to the Backup page.

The backup lands in the backup target directory and is listed on the Backup page with the
reason "Before update <version>". It is stored as a manual backup with the version beside
it, so a previous release reads the record after a switch back; no new data format is
needed. There is no client command that installs an update; the client installs nothing.

### 8.13 Pre-releases

A pre-release (a release candidate, `0.3.0-rc.1`) is offered to installations that ask for
one (OPS-30). An administrator turns the switch "Pre-release updates" on or off on the page
`/updates` or among the security settings (TGL-45, off in every profile). The change goes
through `PATCH /api/v1/settings/security`: it needs the settings permission and a sign-in
within the last five minutes, refuses personal tokens, and is audited (section 8.7). It holds
for the whole installation and is read at once, without a restart. On is a deviation from the
profile, not a weakening: pre-releases pass the same release workflow as final releases.

The rule: **a node offers and installs a pre-release only when the switch is on and
`tenko.toml` does not set `updates.prereleases = false`.** Only root (on Windows an
administrator) writes that file, so `false` locks the switch off and the page says so.
A node that runs a pre-release while the rule says no is offered newer final releases only,
and `latest` in the status can then be older than the running version. The status says why
in `check.prerelease_notice` (code `sys.update.prereleases_off`, parameter `turn_on`:
`switch`, `config` or `both`), and the page shows it beside the switch. Nothing turns the
switch on by itself, not even an upgrade to a pre-release: a security setting changes only
when a person changes it.

How a node finds a pre-release. The default source always gives the newest final release.
With the switch on, a source of the form `.../releases/latest/download/<file>` and the file
allowing it, each check also asks the pinned release location (section 8.11) for the manifest
of a tag, `.../releases/download/v<X.Y.Z>-rc.<N>/<file>`, where release hosting keeps each
release's own manifest (section 6.2). The base is the newer of the running version and the
newest final release; the rows are the base's own version when the base is a pre-release,
and the next patch, minor and major version. Each row asks for `-rc.1`, `-rc.2` and so on (the
base's own row from the number after its own) and ends after two answers "not found" in a
row, so one missing number is crossed, and at `-rc.30` at the latest: at most 120 requests a check, usually six (two per row). The
requests go through the same client as the check, with the same pin, redirect rules, size
limit, validation and single `User-Agent` header; no other host is asked. Of what it finds,
the node adds one release to the stored manifest: the newest one newer than the base whose
files lie inside the release prefix. An answer other than a manifest or "not found" fails
the check, which the status shows, but the final releases are stored all the same, so a
broken or unreachable candidate never hides a final release. Each request may follow at most
three redirects (section 8.11), and one check runs at a time: a check asked for while one
runs ends at once.

The rule holds for an install that is already running too: the install job checks it again
when it verifies, dry-runs and switches the new version, so a job whose pre-release the rule
no longer allows (the switch turned off meanwhile, or `prereleases = false` set and the
service restarted) fails with `update.prerelease_off`, removes the file it fetched and
unpacked, and leaves the running version in place, with the code in the update status.

- **The end of a line.** Once `0.3.0` is out, the base is `0.3.0` and a node on
  `0.3.0-rc.2` is offered `0.3.0`, switch or no switch: a final release ranks above its
  pre-releases. A line that is abandoned (`0.3.0-rc.1` without a `0.3.0`) leaves a node on it
  without offers until a later final release exists.
- **Naming.** Only tags `vX.Y.Z-rc.N` of the next patch, minor or major version are found; a
  jump such as `0.2.0` to `0.4.0-rc.1` is not.
- **Mirrors.** A source of another form gets no requests for release candidates: the mirror
  decides what its manifest lists, and the switch decides only whether its pre-releases are
  offered. A mirror that copies the layout of release hosting under its prefix is searched
  like the default source.
- **Air-gapped installations and the Hardened profile.** An air-gapped installation asks
  nothing; the switch decides whether a pre-release in an uploaded manifest is offered and may
  be uploaded. Hardened checks as usual, so it searches too, and installs uploaded files only.
- **Clusters.** The switch is one value for the installation; every controller runs its own
  check as before. While controllers run different versions, they can find different
  candidates and store the manifest in turn (installs from the UI are refused on a cluster),
  and a controller of a version without the switch that saves the security settings drops it,
  so it falls back to off.

## 9 The layout and the service managers

### 9.1 The layout

Installing from the UI is a switch of a link followed by a restart, so the service manager
must run the binary through a link. The layout under `<data_dir>/updates` is:

```text
<data_dir>/updates/
  0.1.0/tenko            a verified release; one directory per version (tenko.exe on Windows)
  0.2.0/tenko
  0.2.0/release.json     the manifest entry that the file was verified against
  current  -> 0.2.0      the version that the service manager starts
  previous -> 0.1.0      the version that ran before the last switch
  attempt.json           the last install attempt (section 8.6)
```

On Linux the links are symbolic links whose targets are the version names, and a switch is
a rename of a staged link, so `current` is never missing. On Windows they are directory
junctions made with `mklink /J`, which needs no privilege and so can be switched by the
virtual service account; the old junction is removed just before the new one is renamed
into place. Short-lived entries appear while an install runs: `<version>/tenko.part` (a
download in progress), `check-<version>` (the state copy of the dry run) and `current.new`
(a staged link).

A server runs from the layout when its executable lies in the directory that `current`
resolves to. Otherwise the UI shows notices and installs nothing (`layout_missing`).
`current` and `previous` are never removed when old versions are pruned (section 8.1,
`keep_versions`).

`tenko upgrade layout [--config FILE] [--data-dir PATH]`, run as the service account, sets
the layout up from the binary that runs it:

| Found | What it does | Output |
|---|---|---|
| This binary already runs from the layout | Nothing | `this binary runs from the layout (...)` |
| No `current` link | Copies the binary to `updates/<version>/` and creates `current` | `created the layout with version 0.1.0` |
| `current` names an older version | Copies the binary in, points `previous` at the old version and `current` at this one | `switched the layout from 0.1.0 to this binary, 0.2.0` |
| `current` names this version or a newer one | Copies the binary in if it is missing and leaves `current` alone | `the layout runs 0.2.0; this binary (0.1.0) is not newer and was kept aside at /tmp/tmp.1a2B3c/tenko: identical to the layout's copy` |

In each case it then opens the versions `current` and `previous` name to the command line of
the node: each version directory and its binary get mode 0755 (section 9.2). It prints the
path to run, `run: <data_dir>/updates/current/tenko`, and exits with status 0; a failure to
write exits with status 1 and an invalid configuration with status 3 (under a supervisor,
`TENKO_SUPERVISED=1`, a configuration that does not load is reported and the data directory
of `--data-dir` or `TENKO_DATA_DIR` is used). It moves `current` forward only. Going back is
a move of the link by hand (section 7.6).

### 9.2 systemd

A Linux node runs one version: the server, the command an operator types and the unit's
start-up step all run the binary that `current` names. The shipped unit
(`deploy/systemd/tenko.service`) runs from the layout:

```
ExecStartPre=-/var/lib/tenko/updates/current/tenko upgrade layout --data-dir /var/lib/tenko
ExecStart=/var/lib/tenko/updates/current/tenko serve --config /etc/tenko/tenko.toml
StateDirectoryMode=0711
Restart=on-failure
RestartSec=1s
SuccessExitStatus=12
RestartForceExitStatus=12
RestartPreventExitStatus=2 3 4
TimeoutStartSec=120s
StartLimitIntervalSec=300
StartLimitBurst=5
```

Both commands run as the service account (`User=tenko`); no line of the unit has the `+`
or `!` prefix that would run a command with full privileges. The start-up step runs the
same binary as the server. It reads no configuration file and takes the data directory from
its command line, and its leading `-` makes systemd go on whatever it exits with, so a key in
`tenko.toml` that its version does not know never stops a start: the server's own start
decides about the file (section 8.6). It changes no version; it opens the versions `current`
and `previous` name to the command line (a version that an older server installed has mode
0700) and, when the installer's part of the shape below is missing, says so in the journal.
`deploy/systemd/check-hardening.sh` refuses a unit that breaks any of this.

**The command line.** The installer (`deploy/install.sh`) puts it in place:

| Path | Owner, group, mode | What it is |
|---|---|---|
| `/opt/tenko/cli/tenko` | root, a link | The link to `<data_dir>/updates/current/tenko`, so it follows every update and switch back without being written again |
| `/etc/profile.d/tenko-cli.sh` | root:root 0644 | Adds `/opt/tenko/cli` at the end of `PATH` in login shells of the members of `tenko-cli`, never root's (`id -u` not 0); `sudo`'s `secure_path` is not changed |
| `<data_dir>` | tenko:tenko 0711 | Others may pass through it and list nothing; everything with data in it is 0700 |
| `<data_dir>/updates` | tenko:tenko-cli 0750 | The gate: only members of the group `tenko-cli` reach the binaries below it |
| `<data_dir>/updates/<version>/` and its `tenko` | tenko 0755 | Readable and executable for whoever passes the gate |

The group `tenko-cli` has no members until an administrator adds one:

```
usermod -aG tenko-cli alice
```

The account runs `tenko` from its next login. Membership is a matter of trust: a member runs a
program that the service account can replace, so a compromise of the service reaches the
member the next time the member types `tenko`. Give the group to accounts that operate Tenko
and hold nothing the service could not reach anyway. An account that also has administrative
rights (`sudo`, membership of `wheel` or `adm`, keys to other systems) does not belong in it,
because those rights would then be within the service account's reach. This is how the
design works (ADR 0023, item 3), not a defect.

Root never runs `tenko` on the node. `/opt/tenko/cli` is on no `PATH` of root's, and the
binary in the layout refuses root: `tenko health` run as root through the link exits with
status 2 and `exec.unsafe_owner` before it does anything (`tenko --version` alone is
answered first). An administrator who works as root runs the command from a workstation, or
as an account of the group:

```
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u alice -- /opt/tenko/cli/tenko health --url https://localhost:8443 </dev/null 2>&1 | tr -cd '\n[:print:]'
```

That `PATH` does not hold the link, so name it; the member gives the CA root of its own copy
(deploy/README.md, "Configure and check") with `--ca-file`. The
`profile.d` entry puts `/opt/tenko/cli` on the `PATH` of members only, so an administrator
outside the group carries no such `PATH` into `su`, plain or not, and `su -` and `sudo -i`
start root's own login environment. The refusal of the binary protects against a slip with
the genuine binary only: a binary the service account replaced does not refuse, which is why
root's `PATH` never holds the link and members are trusted accounts.

The installer changes nothing below the data directory as root: the group and the mode of
`updates/`, the mode of the data directory and the modes of the two running versions are set
by the service account, which holds `tenko-cli` for the one command that gives `updates/` that
group. The service itself never holds the group. ADR 0023 has the table of every path, who
writes it and who runs it.

Of the paths the service can write, it may execute files only under `updates/` of the data
directory (the versions of the layout, `current`, and the new version that an update's dry
run starts from `updates/<version>/`) and `plugins/` (installed plugins):
`NoExecPaths=/var/lib/tenko /var/log/tenko /tmp /var/tmp` with
`ExecPaths=-/var/lib/tenko/updates -/var/lib/tenko/plugins`, and the installer's drop-in adds
a data directory elsewhere to both. A file the service account writes anywhere else, in the
store, the logs or `/tmp`, cannot be executed by the service; the read-only rest of the
system (the system programs it starts) stays executable.
`deploy/README.md`, "What the service may execute", lists who writes each path.

Status 12 is a request for a restart (an installed update, a switch back, a changed
module set) and is always restarted; `SuccessExitStatus=12` makes it count as a success, so
the journal does not log it as a failure of the unit. The unit sets `TENKO_SUPERVISED=1`, which tells tenko
that a restart after status 12 happens (section 9.4); tenko does not infer it from the
variables systemd passes to every process (`INVOCATION_ID`, `NOTIFY_SOCKET`), because a
shell or a CI runner inside another service inherits them. The statuses 2, 3 and 4 (usage, invalid configuration
or a newer data format, a failed start step) are not, because the same start would fail
again. At most five starts in 300 seconds are allowed, after which systemd leaves the unit
failed until `systemctl reset-failed tenko`.

`TimeoutStartSec=` applies to the start, but a start that copies and migrates the store
extends it as described in section 3.2, so the value needs no change for a long migration.

The unit passes the key-encryption key as a systemd credential: `LoadCredentialEncrypted=`
reads `/etc/tenko/kek.cred` as the credential `tenko_kek`, and
`TENKO_KEK__PROVIDER=systemd_credential` tells tenko to read it from there. It also sets
`LogsDirectory=tenko`, which creates `/var/log/tenko` for `log.file`. The server rotates that
file by size: `[log] max_file_mb` (default 64) is the size at which `tenko.log` moves to
`tenko.log.1`, and `keep_files` (default 5) is how many rotated files stay. The journal
receives the log in either case, so `journalctl -u tenko` in section 7.3 still works.

`deploy/systemd/smoke.sh` tests this on a test host with systemd. Among other steps it
installs two updates through the layout, waits for the restart after exit status 12, and
after each counts the versions the node runs: the server's, the command line's of a member
of `tenko-cli` and the start-up step's must be one.

### 9.3 The Windows service

`tenko service install` sets the layout up unless it is given `--no-update-layout`. It
registers `<data_dir>\updates\current\tenko.exe` as the service executable, copies the
executable that ran the command to `<data_dir>\updates\<version>\tenko.exe`, and creates the
junction `current`. It prints the layout as the line `versions:`. With `--no-update-layout`
it registers the executable itself, as earlier versions did, and installs from the UI stay
off. The service account must be able to write `<data_dir>\updates`; the permissions that
`service install` sets on the data directory give it full control of everything below.

The service writes its log to `<data_dir>\logs\tenko.log`, or to `log.file`, and the file is
rotated by size: `[log] max_file_mb` (default 64) is the size at which `tenko.log` moves to
`tenko.log.1`, and `keep_files` (default 5) is how many rotated files stay. `service install`
registers an Event Log source named like the service in the Application log, and
`service uninstall` removes it. The lines `tenko service starting` and `tenko service
stopped` are always written there; other events go there at the level of `[log] event_log`
(default `warn`). See `deploy/windows/README.md`. `deploy/windows/smoke.ps1` tests the
service life on a Windows host, including an update through the layout that ends with exit
status 12 and a restart by the SCM.

The failure actions of the service restart it after 10 seconds on each of the first three
failures and leave it stopped on the fourth. The count starts over after a day without a
failure. The actions apply to a stop with a non-zero exit status as well as to a crash.
This is how the SCM restarts the server after status 12, and it has two consequences:

- Each restart that the server asks for (an installed update, a module change) counts as a
  failure. A failed update that is switched back takes up to three of them: the switch, the
  failed start of the new version and the switch back. Three restarts therefore keep the
  previous version running after a failed update, but a fourth failure within a day, of
  any kind, leaves the service stopped. Start it with `tenko service start`.
- A new version that crashes before it can read the attempt record uses the restarts up and
  the service stops (section 9.7).

### 9.4 Other supervisors

A server under another supervisor (s6, runit, OpenRC) installs from the UI when it runs from
the layout, is declared with `TENKO_SUPERVISED=1`, and the supervisor does these things:

1. runs `tenko upgrade layout` before the server starts, at least once at install;
2. starts the server through the link, `<data_dir>/updates/current/tenko serve`, resolved at
   each start and not once;
3. starts it again at once when it exits with status 12, whatever its policy for other
   statuses;
4. should not restart it in a loop after status 2, 3 or 4.

A sketch for runit or s6, where the run script is executed again after every exit and runs
as the service account:

```
#!/bin/sh
export TENKO_SUPERVISED=1
/var/lib/tenko/updates/current/tenko upgrade layout --data-dir /var/lib/tenko
exec /var/lib/tenko/updates/current/tenko serve --config /etc/tenko/tenko.toml
```

The layout is created once, as for systemd, by the account from a copy of the release that it
cannot change (the header of `deploy/systemd/tenko.service`, install step 3).

Without `TENKO_SUPERVISED=1`, and outside the Windows service, the UI shows
`unsupervised`: a server that stopped itself for a switch would stay stopped. The variable
is a promise by the administrator that something restarts the process; the systemd unit of
`deploy/` sets it, and a custom unit must set it too.

### 9.5 Existing installations

**Installed by an installer up to 0.0.11.** These installers put a binary of their own at
`/usr/local/bin/tenko` and wrote a unit whose start-up step runs it before every start. An
update from the UI never replaces that file, so it stays at the version first installed: the
command on `PATH` is older than the server, and the start-up step, an old binary that reads
`tenko.toml` strictly, stops every start once the file holds a key that version does not
know. The service cannot change root's unit or root's file, so a server of this release says
so instead: the start page shows the health finding `sys.update.installer_repair`, which
names what is missing and the command, `tenko system diagnostics` lists its code, and the
journal has the same line at each start. Root runs one command once, with the `install.sh` of
this release:

```
sudo bash install.sh --repair
```

It downloads nothing and changes neither the configuration nor the data. It writes the unit
of this release, creates the group `tenko-cli` and the command line (section 9.2), has the
service account set the modes and the group of the layout, removes `/usr/local/bin/tenko` (only
a regular file owned by root that reports itself as `tenko` and that the old unit's start-up
step names; a drop-in of yours that runs it too stops the repair with its name, so that the
start does not fail once the file is gone), and restarts the service when it changed
anything (`--no-start` leaves the restart to you). It prints each change; on a node that has the new shape it changes nothing. Every
other run of the installer of this release, an upgrade or a rerun, does the same on the way.
`--dry-run` shows the steps first. A data directory that the operator moved is given with
`--data-dir`, as at installation; the installer writes the unit's drop-in, the link and the
gate for that place.

**A unit older than the server.** An update from the UI never writes the unit either (ADR
0023). The unit of an installer up to 0.0.11 refuses the system call `capset(2)` and the
address family `AF_NETLINK`, so `ip` exits with status 1 and prints nothing: the node logs
"the default routes cannot be read" at every start, and the topology's root and the scan
methods `arp` and `nd` do not work. A unit with `RestartSec=5s`, which every installer wrote
before the delay became one second, keeps DNS and DHCP unanswered about four seconds longer
at each restart. The finding `sys.update.installer_repair` names each of these gaps in the
installed unit `/etc/systemd/system/tenko.service` (drop-ins are not read), and the same
`install.sh --repair` writes the unit of this release.

**Installed before the layout existed.** Such an installation runs the executable it was
installed with and shows notices only. On Linux, run the installer of this release, which
lays the layout out as the account and writes the unit (`--repair` needs a layout and refuses
without one). A unit with local changes keeps them in a drop-in (`systemctl edit tenko`); the
installer's unit replaces the file itself. The data is not touched.

On Windows, uninstall the service and install it again with the options it had (`--name`,
`--account`, `--manual`). Uninstalling leaves the data directory, its permissions and the
configuration in place:

```
tenko service stop
tenko service uninstall
tenko service install --config C:\ProgramData\Tenko\tenko.toml
tenko service start
```

Run the commands with the new `tenko.exe`: the executable that runs `service install` is the
one copied into the layout.

### 9.6 Disk use

Every installed version is one binary, so the layout is small. After an install is
confirmed, the server removes the oldest version directories until at most
`updates.keep_versions` remain besides the ones `current` and `previous` point at. The
copies in `upgrade-backups` (the newest 3) and the `store.failed-*` directories of a
restore are not pruned by the layout; remove a `store.failed-*` directory, as the service
account, when the cause of a failed upgrade is known.

### 9.7 Recovery when the new version crash-loops

When a new version cannot read the attempt record, it cannot switch back, and the service
manager eventually stops restarting it (section 8.6). The recovery is a move of the link.
The previous version is named by the link `previous` and by `from` in the attempt record.

On Linux, as root. Root reads the link with `readlink` (which follows nothing) and changes
nothing inside the data directory itself: the link and the attempt record are the service
account's, so the account moves the one and removes the other, in a session of its own,
without root's environment and terminal ([ADR 0023](adr/0023-no-root-after-installation.md),
I2; the pattern of section 7.3).

```
systemctl stop tenko                                    # if it is still restarting
readlink /var/lib/tenko/updates/previous | tr -cd '\n[:print:]'  # the version to go back to, 0.1.0
systemctl reset-failed tenko                            # clears the start limit
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u tenko -- ln -sfn 0.1.0 /var/lib/tenko/updates/current </dev/null 2>&1 | tr -cd '\n[:print:]'
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin setsid -w runuser -u tenko -- rm -f /var/lib/tenko/updates/attempt.json </dev/null 2>&1 | tr -cd '\n[:print:]'
systemctl start tenko
```

On Windows the failure actions of the service stop restarting it after the third failure
(section 9.3). Moving the junction back takes a write inside the data directory, which an
elevated prompt must not make, and running maintenance as the service account by hand is
not built yet ([ROADMAP.md](ROADMAP.md)). The service adopts no newer installer's file either
while the attempt record says `restarting` or cannot be read. Restore the backup taken before
the upgrade as section 7.6 says for Windows.

On Linux, two details decide whether this is enough.

- **The attempt record.** An attempt in state `restarting` blocks further installs
  (`in_progress`) for good. Delete the file, as above, or edit `"state"` to `"rolled_back"`
  to keep the record, as the account (`sed -i …` in the form above). The previous version ignores a record about another version.
- **The data format.** If the new version had already migrated the store, the previous
  version refuses the directory (`upgrade.format_newer`, exit status 3) and the store must
  be restored as in section 7.6. The record names the copy in its field `backup`. When it does,
  there is a shortcut: set `"state"` to `"rolled_back"` and `"restore"` to `true`, and the
  previous version puts that copy back by itself at its next start, keeping the replaced
  store as `store.failed-<unix time>`.

## 10 Modules

Modules (OPS-25) are the parts of the product that an installation has at all: `ipam`,
`dns`, `dhcp` and `discovery`. They are independent of roles, which say where a part runs
([ARCHITECTURE.md](ARCHITECTURE.md)). The set is decided once, at start, in this order:

| Order | Source |
|---|---|
| 1 | `modules` in `tenko.toml`, or `TENKO_MODULES=ipam,dns`, when set. It pins the set. |
| 2 | The installation's choice, stored by `PUT /api/v1/system/modules`. The first-run wizard asks what the installation is for, and the choice can be changed later. |
| 3 | Every module. |

A disabled module registers no API routes (they answer 404, like any unknown path), shows no
UI area, registers no job steps and starts no task. A change applies at the next start. A
server under a service manager restarts itself at once with exit status 12 (so a module
change uses one of the three restarts of a Windows service, section 9.3). Otherwise
`GET /api/v1/system/status` carries the warning `sys.modules.restart_required` until the
server is restarted. When `tenko.toml` pins the set, `PUT /api/v1/system/modules` answers
409 `modules.pinned`: change the file instead.

The steps of a DHCP takeover need the DHCP and the DNS module. A set without either is
refused while a takeover, revert or restore job is open (409 `migrate.takeover.running`, `reason`
`module`), and while the stored set lacks either, a takeover start that has a scope left to
start is refused with the same code and reason, also before the restart that applies it.

Modules and upgrades meet in two places. The module set is not part of the data format, and
migrations run on the whole store whatever modules are enabled, so a module that is switched
off still has its data migrated. In the first slice IPAM is the only module that exists,
with its import and move features; the other names are accepted in the configuration and
reserved.

## 11 Open items

| Item | What is missing | Tracked by |
|---|---|---|
| Signed releases | Signatures for the binaries and the image that a node checks, and Authenticode for the Windows binary (the SBOMs and the build provenance attestations exist, section 6.2). The manifest field `signature` is reserved and the build feature `release-signatures` is wired into the install job and off. Until it exists the checksum comes from the same origin as the file (section 8.11). | API-19 |
| Conversion of redb files | A step that runs offline, before the store is opened, for a release that moves to a redb version with another file format. A `Migration` cannot do it (section 4.7). A release should not move across such a change before the step exists. | |
| A fuzz target for the manifest | `ReleaseManifest::parse` reads input from the network and from uploads and needs a fuzz target under `fuzz/` (CONTRIBUTING rule 3); the fuzz harness has no targets yet. | API-15 |
| Writes from a stale member after a migration | A member that starts again on an older binary after the leader migrated is not refused (section 3.7). The leader should refuse forwarded writes from a member whose record does not list the stored format. | Cluster track |
| Throughput of the musl binary | The Linux binary is a static musl binary (section 6.2). M9 was measured on it on 2026-10-16 and 2026-10-17 (76.05 and 75.44 MiB idle); M5 has not been. There is one Linux binary, so there is no fallback: should M5 be poor on it, the allocator is changed inside the musl build. | S3-Q10 |
| The service smoke tests | `deploy/systemd/smoke.sh` and `deploy/windows/smoke.ps1` run on the weekly CI schedule and once by the owner by hand. They do not run on every push. | OPS-13 |
