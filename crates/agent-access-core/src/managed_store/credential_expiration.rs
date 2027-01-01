//! The saved cutoff controls both selection and dispatch. Only metadata
//! displays may treat an unreadable declaration as an unknown expiration.
use super::{DateTime, ManagedStoreError, Utc, Value, input_invalid};
use crate::access::Expiration;
use chrono::Datelike;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CredentialExpiration {
    Unknown,
    Never,
    At(DateTime<Utc>),
}

impl CredentialExpiration {
    pub(crate) fn deadline(self) -> Option<DateTime<Utc>> {
        match self {
            Self::At(deadline) => Some(deadline),
            Self::Unknown | Self::Never => None,
        }
    }

    pub(super) fn classification(self, now: DateTime<Utc>) -> Expiration {
        match self {
            Self::Unknown => Expiration::Unknown,
            Self::Never => Expiration::Never,
            Self::At(deadline) => Expiration::at(deadline, now),
        }
    }
}

fn parse(metadata: &Value) -> Result<CredentialExpiration, &'static str> {
    const DATE_ERROR: &str =
        "metadata.expiresAt must be null or an RFC3339 timestamp with up to nine fractional digits";
    let fields = metadata
        .as_object()
        .ok_or("metadata must be a JSON object")?;
    match (fields.get("expiresAt"), fields.get("neverExpires")) {
        (Some(_), Some(_)) => Err("metadata.expiresAt and metadata.neverExpires conflict"),
        (None, Some(Value::Bool(true))) => Ok(CredentialExpiration::Never),
        (None, Some(_)) => Err("metadata.neverExpires must be true"),
        (None | Some(Value::Null), None) => Ok(CredentialExpiration::Unknown),
        (Some(Value::String(text)), None) => {
            let deadline = DateTime::parse_from_rfc3339(text)
                .map_err(|_| DATE_ERROR)?
                .with_timezone(&Utc);
            // UTC reports also require a four-digit year. Chrono silently
            // discards fractional digits beyond nanoseconds.
            if !(0..=9999).contains(&deadline.year())
                || text.split_once('.').is_some_and(|(_, fraction)| {
                    fraction.bytes().take_while(u8::is_ascii_digit).count() > 9
                })
            {
                return Err(DATE_ERROR);
            }
            Ok(CredentialExpiration::At(deadline))
        }
        _ => Err(DATE_ERROR),
    }
}

pub(super) fn validate_expiration(metadata: &Value) -> Result<(), ManagedStoreError> {
    parse(metadata).map(|_| ()).map_err(input_invalid)
}

pub(crate) fn credential_expiration(
    metadata: &Value,
) -> Result<CredentialExpiration, ManagedStoreError> {
    parse(metadata).map_err(|_| {
        ManagedStoreError::CredentialInvalid(
            "the stored expiration is invalid. Replace the credential to use it again".into(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::super::validate_credential_metadata;
    use super::*;
    use chrono::TimeDelta;
    use serde_json::json;

    #[test]
    fn absent_null_never_and_offset_dates_have_distinct_meanings() {
        for (metadata, expected) in [
            (json!({}), CredentialExpiration::Unknown),
            (json!({"expiresAt": null}), CredentialExpiration::Unknown),
            (json!({"neverExpires": true}), CredentialExpiration::Never),
            (
                json!({"source": {"neverExpires": true}}),
                CredentialExpiration::Unknown,
            ),
        ] {
            validate_credential_metadata(&metadata).unwrap();
            assert_eq!(credential_expiration(&metadata).unwrap(), expected);
            assert_eq!(expected.deadline(), None);
        }
        let metadata = json!({"expiresAt":"2027-01-08T01:00:00.123456789+05:30"});
        validate_credential_metadata(&metadata).unwrap();
        let expiry = credential_expiration(&metadata).unwrap();
        let at = "2027-01-07T19:30:00.123456789Z"
            .parse::<DateTime<Utc>>()
            .unwrap();
        assert_eq!(expiry.deadline(), Some(at));
        let tick = TimeDelta::nanoseconds(1);
        let boundary = at - TimeDelta::days(7);
        assert_eq!(
            expiry.classification(boundary - tick),
            Expiration::Scheduled
        );
        assert_eq!(expiry.classification(boundary), Expiration::ExpiringSoon);
        assert_eq!(expiry.classification(at - tick), Expiration::ExpiringSoon);
        assert_eq!(expiry.classification(at), Expiration::Expired);
    }

    #[test]
    fn invalid_cutoffs_fail_on_input_and_in_saved_rows() {
        for metadata in [
            json!(null),
            json!({"expiresAt": 0}),
            json!({"expiresAt": false}),
            json!({"expiresAt": []}),
            json!({"expiresAt": {}}),
            json!({"expiresAt": ""}),
            json!({"expiresAt": "2027-02-29T01:00:00Z"}),
            json!({"expiresAt": "2027-01-01T01:00:00"}),
            json!({"expiresAt": "2027-01-01T01:00:00+24:00"}),
            json!({"expiresAt": "9999-12-31T23:59:59-01:00"}),
            json!({"expiresAt": "2027-01-01T01:00:00.1234567891Z"}),
            json!({"neverExpires": null}),
            json!({"neverExpires": false}),
            json!({"neverExpires": 1}),
            json!({"neverExpires": "true"}),
            json!({"neverExpires": true, "expiresAt": null}),
            json!({"neverExpires": true, "expiresAt": "2027-01-01T01:00:00Z"}),
        ] {
            assert!(
                matches!(
                    validate_credential_metadata(&metadata),
                    Err(ManagedStoreError::InputInvalid(_))
                ),
                "{metadata}"
            );
            assert!(
                matches!(
                    credential_expiration(&metadata),
                    Err(ManagedStoreError::CredentialInvalid(_))
                ),
                "{metadata}"
            );
        }
    }

    #[test]
    fn expiration_declaration_counts_toward_the_public_metadata_limit() {
        let mut metadata = json!({"source":"", "neverExpires":true});
        let room = 8192 - metadata.to_string().len();
        metadata["source"] = json!("a".repeat(room));
        validate_credential_metadata(&metadata).unwrap();
        metadata["source"] = json!("a".repeat(room + 1));
        assert!(validate_credential_metadata(&metadata).is_err());
    }
}
