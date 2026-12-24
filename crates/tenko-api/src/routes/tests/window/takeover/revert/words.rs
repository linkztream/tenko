//! What a refused revert says, read from the code that words it: the route's function and the
//! modules that submit and run the job, the restore's too, which the same request starts. Which
//! act is safe depends on who answers the scopes, Tenko or Windows, and a refusal does not know
//! it. So it says what stands in the way and ends with [`BY_HAND`], which sends the reader to
//! the way back by hand in the takeover script's README, the one home of the acts.
//!
//! The source is the list: a sentence the code gains, in a refusal or in the API's description,
//! holds no act, and ends with the constant or fails until it stands in [`OTHERS`].

use tenko_migrate::takeover::revert::BY_HAND;

/// The sentences without the constant: the request itself is refused, before the state of a
/// takeover is asked, or a step meets a record that is not there.
const OTHERS: [&str; 7] = [
    "`confirm` is not the takeover's run",
    "the takeover's window holds a scope outside your rights",
    "no such takeover",
    "job {job} is gone",
    "step 1 has not ended",
    "job {job} is gone",
    "the prefix of the DHCPv4 scope {scope} does not exist",
];

/// The verbs that tell a person to act, as an order starts with them. `revert` and `restore`
/// name the jobs in these texts and are not among them.
const ORDERS: [&str; 28] = [
    "cancel", "change", "check", "choose", "close", "create", "delete", "disable", "enable", "go",
    "leave", "let", "make", "move", "open", "prepare", "read", "remove", "renumber", "retry",
    "run", "send", "start", "stop", "switch", "try", "turn", "wait",
];

/// The parts of `text` that order an act: a part starts after a mark or one of these words.
fn acts(text: &str) -> Vec<String> {
    let text = ([" and ", " or ", " then ", " first ", " now ", " only "].iter())
        .fold(text.to_lowercase(), |text, word| text.replace(word, ". "));
    (text.split(['.', ':', ';', ',', '(']).map(str::trim))
        .filter(|part| ORDERS.contains(&part.split(' ').next().unwrap_or_default()))
        .map(str::to_owned)
        .collect()
}

/// The string literals of `source` that hold a space, as they read: comments skipped, a line
/// continuation joined. The sources hold no character literal of a quote.
fn sentences(source: &str) -> Vec<String> {
    let (mut found, mut chars) = (Vec::new(), source.chars().peekable());
    while let Some(c) = chars.next() {
        if c == '/' && chars.peek() == Some(&'/') {
            while chars.next_if(|c| *c != '\n').is_some() {}
        }
        if c != '"' {
            continue;
        }
        let mut text = String::new();
        while let Some(c) = chars.next().filter(|c| *c != '"') {
            match c {
                '\\' => match chars.next() {
                    Some(c) if c.is_whitespace() => {
                        while chars.next_if(|c| c.is_whitespace()).is_some() {}
                    }
                    escaped => text.extend(escaped),
                },
                _ => text.push(c),
            }
        }
        if text.contains(' ') {
            found.push(text);
        }
    }
    found
}

/// The texts this package replaced, each of which was unsafe in some state, are seen as acts.
#[test]
fn an_order_is_seen_wherever_it_stands() {
    for (text, act) in [
        (
            "it has another network now: renumber it back",
            "renumber it back",
        ),
        (
            "both are needed. Then turn both modules on",
            "turn both modules on",
        ),
        (
            "off, first make every server silent",
            "make every server silent",
        ),
        ("go back by hand (prepare Windows)", "go back by hand"),
        ("Windows is off and close the run", "close the run"),
    ] {
        assert!(acts(text).iter().any(|found| found == act), "{text}");
    }
    assert_eq!(acts("Tenko's scope was switched on by it"), [""; 0]);
}

#[test]
fn a_refused_revert_orders_no_act_and_sends_the_reader_to_the_readme() {
    let route = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/routes/migrate.rs"
    ));
    let (_, route) = (route.split_once("\nasync fn revert_takeover(")).expect("the route");
    let (route, _) = route.split_once("\n}\n").expect("its end");
    let [revert, restore] = [
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../tenko-migrate/src/takeover/revert.rs"
        )),
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../tenko-migrate/src/takeover/restore.rs"
        )),
    ]
    .map(|module| module.split_once("\nuse ").expect("the module's code").1);

    let texts: Vec<String> = [route, revert, restore]
        .into_iter()
        .flat_map(sentences)
        .collect();
    for text in &texts {
        assert_eq!(acts(text), [""; 0], "{text}");
    }
    let others = (texts.iter()).filter(|text| !text.ends_with(". {BY_HAND}") && *text != BY_HAND);
    assert_eq!(
        others.collect::<Vec<_>>(),
        OTHERS,
        "a refusal ends with `BY_HAND`"
    );
}

/// The API's description of the revert says what the request does and what it is refused for.
#[test]
fn the_document_of_the_revert_orders_no_act() {
    let document = serde_json::to_value(crate::openapi()).expect("document");
    let post = &document["paths"]["/api/v1/migrate/takeovers/{id}/revert"]["post"];
    let answers = post["responses"].as_object().expect("responses").values();
    for text in answers.chain([post]).map(|part| &part["description"]) {
        assert_eq!(acts(text.as_str().expect("a description")), [""; 0]);
    }
}
