//! RFC 9493 Subject Identifiers and SSF Complex Subjects.

use serde_json::{Map, Value};

/// A Subject Identifier (RFC 9493 §3) in one of the formats this crate
/// applies, or an SSF Complex Subject (SSF §3.3).
///
/// Members a format does not describe are ignored rather than refused: SSF
/// §4.2.3 lets a Transmitter add fields anywhere in a SET and asks the
/// Receiver to ignore what it does not understand.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SubjectId {
    /// `iss_sub` (RFC 9493 §3.2.3): an issuer and a subject, as the `iss`
    /// and `sub` of a token from that issuer.
    IssSub {
        /// `iss`.
        iss: String,
        /// `sub`.
        sub: String,
    },
    /// `email` (RFC 9493 §3.2.2).
    Email {
        /// `email`, as received.
        email: String,
    },
    /// `opaque` (RFC 9493 §3.2.4).
    Opaque {
        /// `id`.
        id: String,
    },
    /// `complex` (SSF §3.3).
    Complex(Complex),
}

/// An SSF Complex Subject (SSF §3.3): the members this crate processes, and
/// the names of the others.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Complex {
    /// `user`: a Subject Identifier for the user.
    pub user: Option<Box<SubjectId>>,
    /// `session`: a Subject Identifier for the session.
    pub session: Option<Box<SubjectId>>,
    /// The names of every other member (`device`, `tenant`, ...), which are
    /// not processed. SSF §3.6 has a Receiver discard an event whose
    /// subject has a critical member it does not process.
    pub unprocessed: Vec<String>,
}

/// Why a Subject Identifier was not accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SubjectError {
    /// Not a JSON object, or no string `format` (RFC 9493 §3).
    #[error("not a subject identifier")]
    Malformed,
    /// A format this crate does not apply. RFC 9493 lets a Receiver fall
    /// back to another identification; an SSF event has none, so the event
    /// is refused rather than silently not applied.
    #[error("format {0:?} is not supported")]
    UnsupportedFormat(String),
    /// A required member is missing, not a string, or empty (RFC 9493
    /// §3.2.2 to §3.2.4: "MUST NOT be null or empty").
    #[error("{0} is missing, empty or not a string")]
    Member(&'static str),
    /// A Complex Subject inside a Complex Subject, or a member that is not
    /// an object (SSF §3.3: members are Simple Subject Members).
    #[error("complex subject member {0} is not a simple subject")]
    ComplexMember(&'static str),
    /// A Complex Subject with no member at all (SSF §3.3: "one or more").
    #[error("complex subject has no members")]
    EmptyComplex,
}

/// The longest string member accepted, in bytes.
pub const MAX_MEMBER_LEN: usize = 1024;

impl SubjectId {
    /// Reads a Subject Identifier from its JSON value.
    ///
    /// # Errors
    ///
    /// [`SubjectError`] when the value is not one of the supported formats
    /// or a member is missing, empty or not a string.
    pub fn from_json(value: &Value) -> Result<Self, SubjectError> {
        Self::parse(value, true)
    }

    fn parse(value: &Value, complex_allowed: bool) -> Result<Self, SubjectError> {
        let object = value.as_object().ok_or(SubjectError::Malformed)?;
        let format = object
            .get("format")
            .and_then(Value::as_str)
            .ok_or(SubjectError::Malformed)?;
        match format {
            "iss_sub" => Ok(Self::IssSub {
                iss: member(object, "iss")?,
                sub: member(object, "sub")?,
            }),
            "email" => Ok(Self::Email {
                email: member(object, "email")?,
            }),
            "opaque" => Ok(Self::Opaque {
                id: member(object, "id")?,
            }),
            "complex" if complex_allowed => Complex::parse(object).map(Self::Complex),
            other => Err(SubjectError::UnsupportedFormat(truncated(other))),
        }
    }
}

impl Complex {
    fn parse(object: &Map<String, Value>) -> Result<Self, SubjectError> {
        let mut complex = Self::default();
        for (name, value) in object {
            match name.as_str() {
                "format" => {}
                "user" => complex.user = Some(Box::new(simple(value, "user")?)),
                "session" => complex.session = Some(Box::new(simple(value, "session")?)),
                other => complex.unprocessed.push(truncated(other)),
            }
        }
        if complex.user.is_none() && complex.session.is_none() && complex.unprocessed.is_empty() {
            return Err(SubjectError::EmptyComplex);
        }
        Ok(complex)
    }
}

/// A processed member of a Complex Subject: a Simple Subject in a
/// supported format.
fn simple(value: &Value, name: &'static str) -> Result<SubjectId, SubjectError> {
    if value
        .as_object()
        .and_then(|o| o.get("format"))
        .and_then(Value::as_str)
        == Some("complex")
    {
        return Err(SubjectError::ComplexMember(name));
    }
    if !value.is_object() {
        return Err(SubjectError::ComplexMember(name));
    }
    SubjectId::parse(value, false)
}

fn member(object: &Map<String, Value>, name: &'static str) -> Result<String, SubjectError> {
    match object.get(name).and_then(Value::as_str) {
        Some(s) if !s.is_empty() && s.len() <= MAX_MEMBER_LEN => Ok(s.to_owned()),
        _ => Err(SubjectError::Member(name)),
    }
}

/// A name from the input, cut for an error message.
fn truncated(s: &str) -> String {
    s.chars().take(64).collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{SubjectError, SubjectId};

    #[test]
    fn simple_formats() {
        assert_eq!(
            SubjectId::from_json(&json!({"format": "iss_sub", "iss": "https://i", "sub": "s"})),
            Ok(SubjectId::IssSub {
                iss: "https://i".into(),
                sub: "s".into()
            })
        );
        assert_eq!(
            SubjectId::from_json(&json!({"format": "email", "email": "a@b.example"})),
            Ok(SubjectId::Email {
                email: "a@b.example".into()
            })
        );
        // An unknown member is ignored (SSF §4.2.3).
        assert_eq!(
            SubjectId::from_json(&json!({"format": "opaque", "id": "x", "extra": 1})),
            Ok(SubjectId::Opaque { id: "x".into() })
        );
    }

    #[test]
    fn rejections() {
        let cases = [
            (json!("x"), SubjectError::Malformed),
            (json!({"id": "x"}), SubjectError::Malformed),
            (json!({"format": 1}), SubjectError::Malformed),
            (
                json!({"format": "phone_number", "phone_number": "+1"}),
                SubjectError::UnsupportedFormat("phone_number".into()),
            ),
            (
                json!({"format": "iss_sub", "iss": "https://i"}),
                SubjectError::Member("sub"),
            ),
            (
                json!({"format": "iss_sub", "iss": "", "sub": "s"}),
                SubjectError::Member("iss"),
            ),
            (
                json!({"format": "email", "email": null}),
                SubjectError::Member("email"),
            ),
            (
                json!({"format": "opaque", "id": 5}),
                SubjectError::Member("id"),
            ),
            (
                json!({"format": "opaque", "id": "x".repeat(1025)}),
                SubjectError::Member("id"),
            ),
            (json!({"format": "complex"}), SubjectError::EmptyComplex),
            (
                json!({"format": "complex", "user": {"format": "complex", "tenant": {}}}),
                SubjectError::ComplexMember("user"),
            ),
            (
                json!({"format": "complex", "session": "s"}),
                SubjectError::ComplexMember("session"),
            ),
        ];
        for (value, expected) in cases {
            assert_eq!(SubjectId::from_json(&value), Err(expected), "{value}");
        }
    }

    /// SSF §3.3 Figure 2 and CAEP §3.1.2 Figure 4.
    #[test]
    fn complex_subjects() {
        let figure_4 = json!({
            "format": "complex",
            "session": {"format": "opaque", "id": "dMTlD|1600802906337.16|16008.16"},
            "user": {
                "format": "iss_sub",
                "iss": "https://idp.example.com/123456789/",
                "sub": "99beb27c-c1c2-4955-882a-e0dc4996fcbc"
            },
            "tenant": {"format": "opaque", "id": "123456789"}
        });
        let SubjectId::Complex(complex) = SubjectId::from_json(&figure_4).unwrap() else {
            panic!("not complex");
        };
        assert_eq!(
            complex.session.as_deref(),
            Some(&SubjectId::Opaque {
                id: "dMTlD|1600802906337.16|16008.16".into()
            })
        );
        assert!(matches!(
            complex.user.as_deref(),
            Some(SubjectId::IssSub { .. })
        ));
        assert_eq!(complex.unprocessed, vec!["tenant".to_owned()]);
        // An unprocessed member's own format is not read.
        let figure_2 = json!({
            "format": "complex",
            "user": {"format": "email", "email": "bar@example.com"},
            "tenant": {"format": "something-else"}
        });
        assert!(SubjectId::from_json(&figure_2).is_ok());
    }
}
