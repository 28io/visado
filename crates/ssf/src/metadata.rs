//! Transmitter Configuration Metadata (SSF 1.0 §7).

use serde_json::Value;

/// The members of a Transmitter's configuration this receiver uses (SSF
/// §7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransmitterMetadata {
    /// `issuer`, identical to the Issuer the configuration was fetched for
    /// (§7.2.4).
    pub issuer: String,
    /// `jwks_uri`: where the keys that sign SETs are (§4.1.4). A
    /// Transmitter that signs must publish it, and this receiver accepts
    /// only signed SETs, so it is required.
    pub jwks_uri: String,
    /// `spec_version`, when present; absent means `1_0-ID1`.
    pub spec_version: Option<String>,
    /// `delivery_methods_supported`.
    pub delivery_methods_supported: Vec<String>,
    /// `verification_endpoint` (§8.1.4.2), when present.
    pub verification_endpoint: Option<String>,
    /// `critical_subject_members` (§3.6).
    pub critical_subject_members: Vec<String>,
}

/// Why a Transmitter's configuration was not used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MetadataError {
    /// Not a JSON object.
    #[error("not a JSON object")]
    Malformed,
    /// `issuer` is missing or differs from the Issuer the configuration
    /// was fetched for (§7.2.4).
    #[error("issuer does not match")]
    Issuer,
    /// A member has the wrong type, or `jwks_uri` is missing.
    #[error("{0} is missing or invalid")]
    Member(&'static str),
}

impl TransmitterMetadata {
    /// Reads the configuration in `body`, fetched for `issuer`. Members
    /// this receiver does not use are ignored. The caller checks the URLs'
    /// schemes: §7.1 requires `https`.
    ///
    /// # Errors
    ///
    /// [`MetadataError`]; per §7.2.4, nothing of a configuration that fails
    /// is used.
    pub fn from_json(body: &[u8], issuer: &str) -> Result<Self, MetadataError> {
        let Ok(Value::Object(object)) = serde_json::from_slice::<Value>(body) else {
            return Err(MetadataError::Malformed);
        };
        if object.get("issuer").and_then(Value::as_str) != Some(issuer) {
            return Err(MetadataError::Issuer);
        }
        let string = |name: &'static str| match object.get(name) {
            None => Ok(None),
            Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
            Some(_) => Err(MetadataError::Member(name)),
        };
        let strings = |name: &'static str| match object.get(name) {
            None => Ok(Vec::new()),
            Some(Value::Array(items)) => items
                .iter()
                .map(|v| v.as_str().map(ToOwned::to_owned))
                .collect::<Option<Vec<_>>>()
                .ok_or(MetadataError::Member(name)),
            Some(_) => Err(MetadataError::Member(name)),
        };
        Ok(Self {
            issuer: issuer.to_owned(),
            jwks_uri: string("jwks_uri")?.ok_or(MetadataError::Member("jwks_uri"))?,
            spec_version: string("spec_version")?,
            delivery_methods_supported: strings("delivery_methods_supported")?,
            verification_endpoint: string("verification_endpoint")?,
            critical_subject_members: strings("critical_subject_members")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{MetadataError, TransmitterMetadata};

    /// SSF §7.2.3 Figure 19.
    #[test]
    fn reads_figure_19() {
        let body = json!({
            "spec_version": "1_0",
            "issuer": "https://tr.example.com",
            "jwks_uri": "https://tr.example.com/jwks.json",
            "delivery_methods_supported": ["urn:ietf:rfc:8935", "urn:ietf:rfc:8936"],
            "configuration_endpoint": "https://tr.example.com/ssf/mgmt/stream",
            "status_endpoint": "https://tr.example.com/ssf/mgmt/status",
            "add_subject_endpoint": "https://tr.example.com/ssf/mgmt/subject:add",
            "remove_subject_endpoint": "https://tr.example.com/ssf/mgmt/subject:remove",
            "verification_endpoint": "https://tr.example.com/ssf/mgmt/verification",
            "critical_subject_members": ["tenant", "user"],
            "authorization_schemes": [{"spec_urn": "urn:ietf:rfc:6749"}, {"spec_urn": "urn:ietf:rfc:8705"}],
            "default_subjects": "NONE"
        });
        let metadata =
            TransmitterMetadata::from_json(body.to_string().as_bytes(), "https://tr.example.com")
                .unwrap();
        assert_eq!(metadata.jwks_uri, "https://tr.example.com/jwks.json");
        assert_eq!(metadata.spec_version.as_deref(), Some("1_0"));
        assert_eq!(
            metadata.verification_endpoint.as_deref(),
            Some("https://tr.example.com/ssf/mgmt/verification")
        );
        assert_eq!(metadata.critical_subject_members, ["tenant", "user"]);
        assert_eq!(metadata.delivery_methods_supported.len(), 2);
    }

    #[test]
    fn rejections() {
        let issuer = "https://tr.example.com";
        let cases = [
            (json!([]), MetadataError::Malformed),
            (
                json!({"issuer": "https://tr.example.com/", "jwks_uri": "https://k"}),
                MetadataError::Issuer,
            ),
            (json!({"issuer": issuer}), MetadataError::Member("jwks_uri")),
            (
                json!({"issuer": issuer, "jwks_uri": 1}),
                MetadataError::Member("jwks_uri"),
            ),
            (
                json!({"issuer": issuer, "jwks_uri": "https://k", "critical_subject_members": "user"}),
                MetadataError::Member("critical_subject_members"),
            ),
            (
                json!({"issuer": issuer, "jwks_uri": "https://k", "critical_subject_members": [1]}),
                MetadataError::Member("critical_subject_members"),
            ),
        ];
        for (body, expected) in cases {
            assert_eq!(
                TransmitterMetadata::from_json(body.to_string().as_bytes(), issuer),
                Err(expected),
                "{body}"
            );
        }
    }
}
