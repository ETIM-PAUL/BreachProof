//! Optional AI helpers. A model only ever *proposes*: it picks a rule name from the
//! library, or drafts a call file. Everything it returns is parsed and checked here,
//! and an exploit still has to replay natively and be proven before it counts.
use anyhow::{anyhow, bail, ensure, Context, Result};
use replay::callfile;

/// The rules a protocol can pick (see `zkvm/replay/src/rules.rs`), by the names rule files use.
pub const RULES: [(&str, &str); 5] = [
    ("solvency", "nobody can take tokens that are not theirs, and a share never becomes worth less (vaults)"),
    ("supply-conservation", "tokens are never created or destroyed without the recorded total supply changing"),
    ("fixed-admin", "the contract's admin can never change"),
    ("no-transfer-without-auth", "nobody's tokens move unless that holder signed"),
    ("no-locked-funds", "the contract never ends up holding tokens that nobody can claim"),
];

/// Sends a system prompt and a user message to a model and returns its text.
pub type Ask<'a> = &'a dyn Fn(&str, &str) -> Result<String>;

/// The Anthropic Messages API. Needs `ANTHROPIC_API_KEY`; `BREACHPROOF_MODEL` overrides the model.
pub fn anthropic(system: &str, user: &str) -> Result<String> {
    let key = std::env::var("ANTHROPIC_API_KEY").context("set ANTHROPIC_API_KEY to use the assistant (or pass --offline for rule drafting)")?;
    let model = std::env::var("BREACHPROOF_MODEL").unwrap_or_else(|_| "claude-sonnet-5-6".into());
    let body = serde_json::json!({
        "model": model,
        "max_tokens": 2048,
        "system": system,
        "messages": [{ "role": "user", "content": user }],
    });
    let resp: serde_json::Value = ureq::post("https://api.anthropic.com/v1/messages")
        .set("x-api-key", &key)
        .set("anthropic-version", "2023-06-01")
        .send_json(body)
        .map_err(|e| anyhow!("the model request failed: {e}"))?
        .into_json()?;
    resp["content"][0]["text"].as_str().map(str::to_string).context("the model returned no text")
}

/// The first `{ ... }` object in a reply, which may be wrapped in prose or code fences.
fn json_object(text: &str) -> Result<serde_json::Value> {
    let (a, b) = (text.find('{'), text.rfind('}'));
    let (Some(a), Some(b)) = (a, b) else { bail!("the model did not return a JSON object") };
    ensure!(a < b, "the model did not return a JSON object");
    serde_json::from_str(&text[a..=b]).context("the model's JSON did not parse")
}

#[derive(Debug)]
pub struct RuleDraft {
    /// Contents of a rule file, ready for `prove --rule`.
    pub file: String,
    pub name: &'static str,
    pub why: String,
}

fn rule_file(name: &str, target: &str, token: &str) -> Result<String> {
    let file = serde_json::json!({ "rule": name, "target": target, "token": token }).to_string();
    callfile::parse_rule(&file).map_err(anyhow::Error::msg).context("target or token is not a valid contract address")?;
    Ok(file)
}

/// A rule picked without a model: the library rule whose keywords match the description best.
pub fn offline_rule(description: &str) -> Result<(&'static str, String)> {
    const WORDS: [(&str, &[&str]); 5] = [
        ("solvency", &["steal", "drain", "theft", "insolv", "share", "vault", "withdraw", "solven", "price"]),
        ("supply-conservation", &["mint", "supply", "inflat", "printing", "out of thin air", "burn"]),
        ("fixed-admin", &["admin", "owner", "takeover", "take over", "ownership", "upgrade"]),
        ("no-transfer-without-auth", &["transfer", "unsigned", "without sign", "unauthori", "auth", "permission", "someone else's"]),
        ("no-locked-funds", &["lock", "stuck", "freeze", "frozen", "orphan", "unclaimable", "trapped"]),
    ];
    let d = description.to_lowercase();
    let scored: Vec<(usize, &'static str)> = WORDS.iter().map(|(n, ws)| (ws.iter().filter(|w| d.contains(**w)).count(), *n)).collect();
    let best = scored.iter().max_by_key(|(s, _)| *s).unwrap();
    let ties = scored.iter().filter(|(s, _)| *s == best.0).count();
    ensure!(best.0 > 0, "no library rule matches that description; say what must never happen (steal, mint, admin change, unsigned transfer, locked funds)");
    ensure!(ties == 1, "the description fits several rules equally; be more specific or use the model (no --offline)");
    Ok((best.1, format!("keyword match for {}", best.1)))
}

pub fn draft_rule(description: &str, target: &str, token: &str, ask: Ask) -> Result<RuleDraft> {
    let list: String = RULES.iter().map(|(n, d)| format!("- {n}: {d}\n")).collect();
    let system = format!(
        "You choose which Breachproof rule best captures what a smart-contract developer says must never happen. \
         Rules:\n{list}Answer with one JSON object only: {{\"rule\": \"<one of the names above>\", \"why\": \"<one sentence>\"}}. \
         If none fits, answer {{\"rule\": \"none\", \"why\": \"<what is missing>\"}}."
    );
    let reply = ask(&system, description)?;
    let v = json_object(&reply)?;
    let name = v["rule"].as_str().unwrap_or_default();
    let why = v["why"].as_str().unwrap_or_default().to_string();
    let Some((name, _)) = RULES.iter().find(|(n, _)| *n == name) else {
        bail!("no library rule fits ({name}): {why}");
    };
    // Target and token come from the user, never from the model.
    Ok(RuleDraft { file: rule_file(name, target, token)?, name, why })
}

/// Turn a Soroban test into a call file. `allowed` are the contracts the calls may touch.
pub fn calls_from_test(test_source: &str, source: &str, allowed: &[&str], ask: Ask) -> Result<String> {
    let system = "You convert a Rust Soroban test into the call list of an exploit. Output one JSON object only: \
        {\"calls\": [{\"contract\": \"C...\", \"function\": \"name\", \"args\": [\"<type>:<value>\", ...]}]}. \
        Argument types: address, i128, u128, u64, i64, u32, i32, bool, symbol, string, bytes (hex). \
        Example args: \"address:G...\", \"i128:80000\". Use only the contract addresses the user lists. \
        Include only the calls that perform the attack, in order. Do not invent addresses: use the ones in the user message.";
    let user = format!("Contracts you may call:\n{}\nHunter account (transaction source): {source}\n\nTest:\n{test_source}", allowed.join("\n"));
    let v = json_object(&ask(system, &user)?)?;
    let calls = v["calls"].as_array().context("the reply has no \"calls\" list")?;
    ensure!(!calls.is_empty(), "the reply has no calls");
    for (i, c) in calls.iter().enumerate() {
        let contract = c["contract"].as_str().unwrap_or_default();
        ensure!(allowed.contains(&contract), "call {i} targets {contract}, which is not one of the contracts you listed");
    }
    // The source is always the account the hunter gave, whatever the model wrote.
    let file = serde_json::to_string_pretty(&serde_json::json!({ "source": source, "calls": calls }))?;
    callfile::parse(&file).map_err(anyhow::Error::msg).context("the drafted calls are not a valid call file")?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: &str = "CDWSDCCCCECVE7WPID2BRKPXPP67WLCZNSWRN2SUIRGX6XJB7RBPQLKP";
    const TOKEN: &str = "CC36I4F5O7XRTYHRFCV3AVWHU5XUF74M553Z6KQRVN6LNIFHKL2QBONO";
    const HUNTER: &str = "GDME7LFVCCVMPBHVVBMMMGJKOSX5SHGEQDK4A4ZNRX3MWGUI2Q3JOAQ5";
    const VICTIM: &str = "GB4HQ5YBGP7LF4VKGPRTF7RAB6KPQUFT27AQHEDPYVAUHTA2XL4YNM72";

    fn says(reply: &'static str) -> impl Fn(&str, &str) -> Result<String> {
        move |_, _| Ok(reply.to_string())
    }

    #[test]
    fn the_model_picks_a_rule_and_the_addresses_stay_the_users() {
        let d = draft_rule("nobody should be able to take another user's deposit", TARGET, TOKEN, &says("Sure!\n```json\n{\"rule\":\"solvency\",\"why\":\"theft of deposits\"}\n```")).unwrap();
        assert_eq!(d.name, "solvency");
        let r = callfile::parse_rule(&d.file).unwrap();
        assert_eq!(r.id, replay::RuleId::Solvency);
    }

    #[test]
    fn an_unknown_or_missing_rule_is_refused() {
        assert!(draft_rule("x", TARGET, TOKEN, &says("{\"rule\":\"none\",\"why\":\"needs an oracle rule\"}")).unwrap_err().to_string().contains("needs an oracle rule"));
        assert!(draft_rule("x", TARGET, TOKEN, &says("{\"rule\":\"rm -rf\",\"why\":\"\"}")).is_err());
        assert!(draft_rule("x", TARGET, TOKEN, &says("I think solvency")).is_err());
    }

    #[test]
    fn a_bad_address_is_refused_even_when_the_model_is_fine() {
        assert!(draft_rule("x", "nope", TOKEN, &says("{\"rule\":\"fixed-admin\",\"why\":\"\"}")).is_err());
    }

    #[test]
    fn offline_matching_finds_each_library_rule() {
        for (text, want) in [
            ("someone could drain the vault", "solvency"),
            ("an attacker mints tokens and inflates the supply", "supply-conservation"),
            ("the admin must never be taken over", "fixed-admin"),
            ("tokens must not move without the holder's signature, no unauthorized transfer", "no-transfer-without-auth"),
            ("funds must never get stuck or frozen", "no-locked-funds"),
        ] {
            assert_eq!(offline_rule(text).unwrap().0, want, "{text}");
        }
        assert!(offline_rule("make it pretty").is_err());
        assert!(offline_rule("admin can mint").is_err(), "a tie is not guessed");
    }

    fn call(contract: &str) -> String {
        format!("{{\"calls\":[{{\"contract\":\"{contract}\",\"function\":\"withdraw\",\"args\":[\"address:{VICTIM}\",\"i128:80000\",\"address:{HUNTER}\"]}}]}}")
    }

    #[test]
    fn a_test_becomes_a_call_file_that_parses_with_the_hunters_source() {
        let reply = Box::leak(format!("Here you go:\n{}", call(TARGET)).into_boxed_str());
        let f = calls_from_test("#[test] fn t() {}", HUNTER, &[TARGET, TOKEN], &says(reply)).unwrap();
        let v: serde_json::Value = serde_json::from_str(&f).unwrap();
        assert_eq!(v["source"], HUNTER);
        assert_eq!(callfile::parse(&f).unwrap().len(), 1);
    }

    #[test]
    fn calls_to_other_contracts_or_bad_arguments_are_refused() {
        let other = "CCJ5EHJ263ORDXIGTSMHJOFFH7YHKE5FDTRZHV3KGUBS7IV7DKID77YJ";
        let reply = Box::leak(call(other).into_boxed_str());
        assert!(calls_from_test("t", HUNTER, &[TARGET, TOKEN], &says(reply)).unwrap_err().to_string().contains("not one of the contracts"));
        let bad = Box::leak(call(TARGET).replace("i128:80000", "i128:lots").into_boxed_str());
        assert!(calls_from_test("t", HUNTER, &[TARGET, TOKEN], &says(bad)).is_err());
        assert!(calls_from_test("t", HUNTER, &[TARGET], &says("{\"calls\":[]}")).is_err());
        assert!(calls_from_test("t", HUNTER, &[TARGET], &says("no json here")).is_err());
    }

    #[test]
    fn the_prompt_carries_only_what_the_user_gave() {
        let seen = std::cell::RefCell::new(String::new());
        let ask = |s: &str, u: &str| -> Result<String> {
            *seen.borrow_mut() = format!("{s}\n{u}");
            Ok(call(TARGET))
        };
        calls_from_test("MY_TEST_BODY", HUNTER, &[TARGET], &ask).unwrap();
        let p = seen.borrow();
        assert!(p.contains("MY_TEST_BODY") && p.contains(TARGET) && p.contains(HUNTER));
    }
}
