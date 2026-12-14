//! Telegram channel pairing, unpair/revoke, and status transport contract (CAMP-H R3 / SPEC-GAP-0052).
//!
//! Coordinates broader UI screen parity with Wave 5 while exposing the canonical Rust transport
//! surface for `/v1/channels/telegram/status`, `/pairing/challenge`, `/pairing/complete`,
//! `/pairing/revoke`, and `/bot/configure`.

use serde::{Deserialize, Serialize};

pub const ROUTE_TELEGRAM_STATUS: &str = "/v1/channels/telegram/status";
pub const ROUTE_TELEGRAM_BOT_CONFIGURE: &str = "/v1/channels/telegram/bot/configure";
pub const ROUTE_TELEGRAM_BOT_WEBHOOK_REGISTER: &str = "/v1/channels/telegram/bot/webhook/register";
pub const ROUTE_TELEGRAM_BOT_REVOKE: &str = "/v1/channels/telegram/bot/revoke";
pub const ROUTE_TELEGRAM_PAIRING_CHALLENGE: &str = "/v1/channels/telegram/pairing/challenge";
pub const ROUTE_TELEGRAM_PAIRING_COMPLETE: &str = "/v1/channels/telegram/pairing/complete";
pub const ROUTE_TELEGRAM_PAIRING_REVOKE: &str = "/v1/channels/telegram/pairing/revoke";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramChallengeDto {
    pub nonce: String,
    pub token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramPairCompleteRequest {
    pub chat_id: i64,
    pub nonce: String,
    pub token: String,
    #[serde(default = "default_bot_ref")]
    pub bot_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telegram_user_id: Option<i64>,
    #[serde(default = "default_chat_type")]
    pub chat_type: String,
}

fn default_bot_ref() -> String {
    "default".to_owned()
}

fn default_chat_type() -> String {
    "private".to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelegramPairCompleteResponse {
    pub paired: bool,
    pub chat_id: i64,
    #[serde(default = "default_bot_ref")]
    pub bot_ref: String,
    #[serde(default)]
    pub telegram_user_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramRevokeRequest {
    pub chat_id: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelegramRevokeResponse {
    pub revoked: bool,
    pub chat_id: i64,
    #[serde(default = "default_bot_ref")]
    pub bot_ref: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelegramBotStatusDto {
    pub bot_ref: String,
    pub mode: String,
    pub active: bool,
    pub last_update_id: i64,
    #[serde(default)]
    pub config_generation: Option<i64>,
    #[serde(default)]
    pub webhook_registered_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelegramPairingStatusDto {
    pub chat_id: i64,
    pub bot_ref: String,
    #[serde(default)]
    pub telegram_user_id: Option<i64>,
    pub chat_type: String,
    pub active: bool,
    #[serde(default)]
    pub pairing_generation: Option<i64>,
    #[serde(default)]
    pub verified_via_bot_update: Option<bool>,
    #[serde(default)]
    pub reauth_required: Option<bool>,
    #[serde(default)]
    pub paired_at: Option<String>,
    #[serde(default)]
    pub revoked_at: Option<String>,
    #[serde(default)]
    pub last_command_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramChannelStatusDto {
    #[serde(default)]
    pub bots: Vec<TelegramBotStatusDto>,
    #[serde(default)]
    pub pairings: Vec<TelegramPairingStatusDto>,
}

#[cfg(all(not(target_arch = "wasm32"), feature = "native-http"))]
impl crate::product_http::ProductClient {
    pub fn telegram_status(
        &self,
    ) -> Result<TelegramChannelStatusDto, crate::error::TransportError> {
        self.get_json(ROUTE_TELEGRAM_STATUS)
    }

    pub fn telegram_pairing_challenge(
        &self,
    ) -> Result<TelegramChallengeDto, crate::error::TransportError> {
        self.post_json(
            ROUTE_TELEGRAM_PAIRING_CHALLENGE,
            &serde_json::json!({}),
            None,
            "telegram.pairing.challenge",
            true,
        )
    }

    pub fn telegram_pairing_complete(
        &self,
        req: &TelegramPairCompleteRequest,
    ) -> Result<TelegramPairCompleteResponse, crate::error::TransportError> {
        self.post_json(
            ROUTE_TELEGRAM_PAIRING_COMPLETE,
            req,
            None,
            "telegram.pairing.complete",
            true,
        )
    }

    pub fn telegram_pairing_revoke(
        &self,
        chat_id: i64,
    ) -> Result<TelegramRevokeResponse, crate::error::TransportError> {
        self.post_json(
            ROUTE_TELEGRAM_PAIRING_REVOKE,
            &TelegramRevokeRequest { chat_id },
            None,
            "telegram.pairing.revoke",
            true,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telegram_dtos_roundtrip_and_match_backend_contract() {
        let status_json = r#"{
            "bots": [{
                "botRef": "main-bot",
                "mode": "webhook",
                "active": true,
                "lastUpdateId": 42,
                "updatedAt": "2026-12-14T03:00:00+00:00",
                "revokedAt": null
            }],
            "pairings": [{
                "chatId": 987654321,
                "botRef": "main-bot",
                "telegramUserId": 123456,
                "chatType": "private",
                "active": true,
                "pairedAt": "2026-12-14T03:00:00+00:00",
                "revokedAt": null,
                "lastCommandAt": null
            }]
        }"#;
        let parsed: TelegramChannelStatusDto =
            serde_json::from_str(status_json).expect("parse TelegramChannelStatusDto");
        assert_eq!(parsed.bots.len(), 1);
        assert_eq!(parsed.bots[0].bot_ref, "main-bot");
        assert_eq!(parsed.bots[0].mode, "webhook");
        assert_eq!(parsed.pairings.len(), 1);
        assert_eq!(parsed.pairings[0].chat_id, 987654321);
        assert_eq!(parsed.pairings[0].telegram_user_id, Some(123456));

        let req = TelegramPairCompleteRequest {
            chat_id: 987654321,
            nonce: "abcdef0123456789".to_owned(),
            token: "0123456789abcdef0123456789abcdef".to_owned(),
            bot_ref: "main-bot".to_owned(),
            telegram_user_id: Some(123456),
            chat_type: "private".to_owned(),
        };
        let ser = serde_json::to_value(&req).expect("serialize pair request");
        assert_eq!(ser["chat_id"], 987654321);
        assert_eq!(ser["bot_ref"], "main-bot");
        assert_eq!(ser["telegram_user_id"], 123456);
    }

    #[test]
    fn telegram_route_constants_are_canonical() {
        assert_eq!(ROUTE_TELEGRAM_STATUS, "/v1/channels/telegram/status");
        assert_eq!(
            ROUTE_TELEGRAM_PAIRING_CHALLENGE,
            "/v1/channels/telegram/pairing/challenge"
        );
        assert_eq!(
            ROUTE_TELEGRAM_PAIRING_COMPLETE,
            "/v1/channels/telegram/pairing/complete"
        );
        assert_eq!(
            ROUTE_TELEGRAM_PAIRING_REVOKE,
            "/v1/channels/telegram/pairing/revoke"
        );
    }
}
