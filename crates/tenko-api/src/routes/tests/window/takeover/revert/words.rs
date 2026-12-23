//! What the refusals of a revert say, read from the code that words them: the route's function
//! and the module that submits and runs the job. Tenko serves or Windows serves, never both, and
//! a revert sent before Windows serves leaves neither, so a text that asks for the revert again
//! says when to send it.
//!
//! The walk over the refusals of `revert::submit` (`tenko-migrate`, `revert_answering.rs`) goes
//! over a list somebody wrote: it never saw the 501 the route words itself, and it passed a
//! text that asks in words of its own. Here the source is the list: a sentence the code gains
//! ends with [`AGAIN`] or fails until it stands in [`ASKS_NOTHING`]. Blind to a text built in
//! another file, such as the refusal for another answering scope, whose end `expect_state.rs`
//! reads from the answer.

/// How every text ends that asks for the revert again.
const AGAIN: &str = "go back by hand as the takeover script's README says (\"Going back by \
                     hand\"), and send the revert again only when Windows serves every scope of \
                     the window";

/// The sentences that ask for no revert, as the code writes them.
const ASKS_NOTHING: [&str; 10] = [
    // The route.
    "`confirm` is not the takeover's run",
    // For a takeover still `silencing`: the restore, which switches no scope off.
    "the DHCP or the DNS module is off on this node: turn both on to revert the takeover",
    "the takeover's window holds a scope outside your rights",
    // The revert's module.
    "no such takeover",
    // The way back ends with the run's close, not with a revert.
    "Tenko no longer knows the Windows server of {scope}: its mirrors are deleted, so its \
     takeover cannot be reverted. Go back by hand as the takeover script's README says (\"Going \
     back by hand\"): prepare every Windows server while Tenko serves, then make Tenko silent, \
     then turn Windows on, and close the run in place of the revert",
    "the takeover rolled back: Tenko's scope was never switched on by it",
    "the takeover's window is reverted already",
    "the takeover is `{now}`, not in the state the request was decided on: read it again",
    "job {job} is gone",
    "step 1 has not ended",
];

/// The string literals of `source` that hold a space, as they read: comments skipped, a line
/// continuation joined. The two sources hold no character literal of a quote.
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

#[test]
fn every_text_of_the_revert_that_asks_for_it_again_says_when_to_send_it() {
    let route = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/routes/migrate.rs"
    ));
    let (_, route) = (route.split_once("\nasync fn revert_takeover(")).expect("the route");
    let (route, _) = route.split_once("\n}\n").expect("its end");
    let module = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../tenko-migrate/src/takeover/revert.rs"
    ));
    let (_, module) = module.split_once("\nuse ").expect("the module's code");

    let mut silent: Vec<String> = [route, module].into_iter().flat_map(sentences).collect();
    silent.retain(|text| !text.ends_with("{AGAIN}") && text != AGAIN);
    assert_eq!(
        silent, ASKS_NOTHING,
        "a text that asks for the revert again ends with `revert::AGAIN`"
    );
}
