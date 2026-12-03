// SPDX-FileCopyrightText: Heiko Schaefer <heiko.schaefer@posteo.de>
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::path::PathBuf;

use card_backend_pcsc::PcscBackend;
use openpgp_card::{
    Card,
    ocard::{KeyType, Transaction, crypto::PublicKeyMaterial},
    state::Open,
};
use ssh_agent_lib::proto::Identity;

use crate::ssh::get_ssh_pubkey;

fn parse_card_order(raw: &str) -> Vec<String> {
    raw.lines()
        .map(|line| line.split('#').next().unwrap_or(""))
        .flat_map(|line| line.split(|c: char| c == ',' || c.is_whitespace()))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase)
        .collect()
}

fn card_order_config_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("openpgp-card").join("card-order"));
    }
    let home = std::env::var("HOME").ok()?;
    Some(
        PathBuf::from(home)
            .join(".config")
            .join("openpgp-card")
            .join("card-order"),
    )
}

/// Return preferred OpenPGP card idents (e.g. `0006:33855990`), highest priority first.
///
/// Reads `OPENPGP_CARD_ORDER` if set (comma/whitespace-separated), otherwise
/// `$XDG_CONFIG_HOME/openpgp-card/card-order` (`~/.config/openpgp-card/card-order`).
fn preferred_card_order() -> Vec<String> {
    if let Ok(env_val) = std::env::var("OPENPGP_CARD_ORDER") {
        let parsed = parse_card_order(&env_val);
        if !parsed.is_empty() {
            return parsed;
        }
    }

    if let Some(path) = card_order_config_path()
        && let Ok(contents) = std::fs::read_to_string(&path)
    {
        return parse_card_order(&contents);
    }

    Vec::new()
}

fn card_rank(ident: &str, order: &[String]) -> usize {
    let upper = ident.to_ascii_uppercase();
    order
        .iter()
        .position(|o| o == &upper)
        .unwrap_or(usize::MAX)
}

/// Open all plugged-in OpenPGP cards, ordered by `preferred_card_order()`.
/// Cards not listed preserve their original PC/SC enumeration order after listed ones.
pub(crate) fn ordered_cards() -> Result<Vec<(String, Card<Open>)>, openpgp_card::Error> {
    let backends = PcscBackend::cards(None)?;
    let order = preferred_card_order();

    let mut cards = Vec::new();
    for b in backends.filter_map(|c| c.ok()) {
        // Skip cards without an OpenPGP card application (e.g. PKCS#15 cards)
        let Ok(mut card) = Card::<Open>::new(b)
            .inspect_err(|e| log::debug!("ordered_cards: skipping card that failed to open: {e}"))
        else {
            continue;
        };

        let Ok(aid) = card
            .transaction()
            .and_then(|mut tx| tx.card().application_related_data())
            .and_then(|ard| ard.application_id())
        else {
            continue;
        };

        cards.push((aid.ident(), card));
    }

    if !order.is_empty() {
        cards.sort_by_key(|(ident, _)| card_rank(ident, &order));
    }

    Ok(cards)
}

/// Enumerate the ssh identities of all plugged in OpenPGP card AUTH slots
pub(crate) fn list_ssh_identities() -> Result<Vec<Identity>, Box<dyn std::error::Error>> {
    let mut ids = vec![];

    for (ident, mut card) in ordered_cards()? {
        let Ok(mut tx) = card.transaction() else {
            continue;
        };

        if let Ok(pubkey) = tx.card().public_key(KeyType::Authentication)
            && let Ok(ssh) = get_ssh_pubkey(&pubkey)
        {
            let id = Identity {
                credential: ssh.into(),
                comment: ident,
            };

            ids.push(id);
        }
    }

    Ok(ids)
}

// Return the AUT `PublicKeyMaterial` of the card `tx` if the key material matches with `blob`
pub(crate) fn match_ssh_blob(
    tx: &mut Transaction,
    blob: &ssh_key::public::KeyData,
) -> Option<PublicKeyMaterial> {
    if let Ok(pkm) = tx.public_key(KeyType::Authentication)
        && let Ok(ssh) = get_ssh_pubkey(&pkm)
    {
        log::debug!(
            "match_ssh_blob: searching blob {:02x?}, found on card {:02x?}",
            blob,
            ssh
        );

        if &ssh == blob {
            return Some(pkm);
        }
    }

    None
}

// FIXME: replace with a filter function, so main can directly iterate over cards.
// Main shouldn't need to re-open a transaction.
pub(crate) fn card_by_ident(ident: &str) -> Result<Card<Open>, openpgp_card::Error> {
    let backends = PcscBackend::cards(None)?;

    for b in backends.filter_map(|c| c.ok()) {
        // Skip cards without an OpenPGP card application (e.g. PKCS#15 cards)
        let Ok(mut card) = Card::<Open>::new(b)
            .inspect_err(|e| log::debug!("card_by_ident: skipping card that failed to open: {e}"))
        else {
            continue;
        };

        let Ok(aid) = card
            .transaction()
            .and_then(|mut tx| tx.card().application_related_data())
            .and_then(|ard| ard.application_id())
        else {
            continue;
        };

        if aid.ident() == ident.to_ascii_uppercase() {
            return Ok(card);
        }
    }

    Err(openpgp_card::Error::NotFound(format!(
        "Couldn't open card '{}'",
        ident
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_order_handles_comments_commas_and_case() {
        let raw = "
            # Dock NFCs first
            0006:33855990, 0006:38837282 # inline comment
            0006:38751311
        ";
        assert_eq!(
            parse_card_order(raw),
            vec!["0006:33855990", "0006:38837282", "0006:38751311"]
        );
    }

    #[test]
    fn sort_preserves_unlisted_cards_after_listed() {
        let order = parse_card_order("0006:33855990,0006:38837282,0006:38751311");
        let mut cards = vec!["0006:99999999", "0006:38751311", "0006:33855990", "0006:11111111"];
        cards.sort_by_key(|ident| card_rank(ident, &order));
        assert_eq!(
            cards,
            vec!["0006:33855990", "0006:38751311", "0006:99999999", "0006:11111111"]
        );
    }
}
