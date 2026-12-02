use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Components that can be selected by an installation profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Component {
    #[serde(rename = "amneziawg")]
    AmneziaWg,
    #[serde(rename = "hysteria2")]
    Hysteria2,
    #[serde(rename = "mtproto")]
    Mtproto,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileManifest {
    pub schema_version: u32,
    pub default_profile: String,
    pub profiles: BTreeMap<String, Vec<Component>>,
    #[serde(default)]
    pub optional_components: BTreeMap<String, Vec<Component>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSelection {
    pub profile: String,
    pub components: BTreeSet<Component>,
}

#[derive(Debug, Error)]
pub enum ProfileError {
    #[error("invalid profile manifest: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported profile manifest schema version {0}")]
    UnsupportedSchema(u32),
    #[error("profile manifest has no profiles")]
    NoProfiles,
    #[error("default profile '{0}' is not defined")]
    MissingDefault(String),
    #[error("invalid profile name '{0}'")]
    InvalidProfileName(String),
    #[error("profile '{profile}' contains duplicate component '{component:?}'")]
    DuplicateComponent {
        profile: String,
        component: Component,
    },
    #[error("optional components refer to unknown profile '{0}'")]
    UnknownOptionalProfile(String),
    #[error("component '{component:?}' is both required and optional for profile '{profile}'")]
    RequiredAndOptional {
        profile: String,
        component: Component,
    },
    #[error("unknown installation profile '{0}'")]
    UnknownProfile(String),
    #[error("component '{component:?}' is not optional for profile '{profile}'")]
    OptionalNotAllowed {
        profile: String,
        component: Component,
    },
    #[error(
        "optional component '{component:?}' was selected more than once for profile '{profile}'"
    )]
    DuplicateOptional {
        profile: String,
        component: Component,
    },
}

impl ProfileManifest {
    pub fn from_json(source: &str) -> Result<Self, ProfileError> {
        let manifest: Self = serde_json::from_str(source)?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.schema_version != 1 {
            return Err(ProfileError::UnsupportedSchema(self.schema_version));
        }
        if self.profiles.is_empty() {
            return Err(ProfileError::NoProfiles);
        }
        if !self.profiles.contains_key(&self.default_profile) {
            return Err(ProfileError::MissingDefault(self.default_profile.clone()));
        }

        for (name, required) in &self.profiles {
            if !valid_profile_name(name) {
                return Err(ProfileError::InvalidProfileName(name.clone()));
            }
            ensure_unique(name, required)?;
        }

        for (name, optional) in &self.optional_components {
            let Some(required) = self.profiles.get(name) else {
                return Err(ProfileError::UnknownOptionalProfile(name.clone()));
            };
            ensure_unique(name, optional)?;
            for component in optional {
                if required.contains(component) {
                    return Err(ProfileError::RequiredAndOptional {
                        profile: name.clone(),
                        component: *component,
                    });
                }
            }
        }
        Ok(())
    }

    /// Resolve a requested profile and its explicitly selected optional components.
    /// An omitted profile resolves to the manifest's declared default.
    pub fn resolve<I>(
        &self,
        requested_profile: Option<&str>,
        selected_optional: I,
    ) -> Result<ProfileSelection, ProfileError>
    where
        I: IntoIterator<Item = Component>,
    {
        let name = requested_profile.unwrap_or(&self.default_profile);
        let required = self
            .profiles
            .get(name)
            .ok_or_else(|| ProfileError::UnknownProfile(name.to_owned()))?;
        let allowed_optional = self.optional_components.get(name);
        let mut components: BTreeSet<Component> = required.iter().copied().collect();
        let mut selected = BTreeSet::new();

        for component in selected_optional {
            if !selected.insert(component) {
                return Err(ProfileError::DuplicateOptional {
                    profile: name.to_owned(),
                    component,
                });
            }
            if !allowed_optional.is_some_and(|allowed| allowed.contains(&component)) {
                return Err(ProfileError::OptionalNotAllowed {
                    profile: name.to_owned(),
                    component,
                });
            }
            components.insert(component);
        }

        Ok(ProfileSelection {
            profile: name.to_owned(),
            components,
        })
    }
}

fn valid_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn ensure_unique(name: &str, components: &[Component]) -> Result<(), ProfileError> {
    let mut seen = BTreeSet::new();
    for component in components {
        if !seen.insert(*component) {
            return Err(ProfileError::DuplicateComponent {
                profile: name.to_owned(),
                component: *component,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Component, ProfileError, ProfileManifest};

    const MANIFEST: &str = include_str!("../../../config/profiles.json");

    fn manifest() -> ProfileManifest {
        ProfileManifest::from_json(MANIFEST).expect("repository profile manifest is valid")
    }

    #[test]
    fn repository_manifest_is_the_source_of_truth() {
        let value = manifest();
        assert_eq!(value.default_profile, "full");
        assert_eq!(
            value.profiles["full"],
            vec![
                Component::AmneziaWg,
                Component::Hysteria2,
                Component::Mtproto
            ]
        );
        assert_eq!(value.profiles["hysteria"], vec![Component::Hysteria2]);
        assert_eq!(value.profiles["amnezia"], vec![Component::AmneziaWg]);
        assert_eq!(value.profiles["mtproto"], vec![Component::Mtproto]);
        assert_eq!(
            value.optional_components["hysteria"],
            vec![Component::Mtproto]
        );
        assert_eq!(
            value.optional_components["amnezia"],
            vec![Component::Mtproto]
        );
    }

    #[test]
    fn omitted_profile_resolves_to_full() {
        let selected = manifest().resolve(None, []).unwrap();
        assert_eq!(selected.profile, "full");
        assert_eq!(selected.components.len(), 3);
    }

    #[test]
    fn optional_mtproto_can_be_added_to_hysteria_profile() {
        let selected = manifest()
            .resolve(Some("hysteria"), [Component::Mtproto])
            .unwrap();
        assert_eq!(selected.components.len(), 2);
        assert!(selected.components.contains(&Component::Hysteria2));
        assert!(selected.components.contains(&Component::Mtproto));
    }

    #[test]
    fn optional_component_cannot_be_added_to_mtproto_profile() {
        let error = manifest()
            .resolve(Some("mtproto"), [Component::AmneziaWg])
            .unwrap_err();
        assert!(matches!(error, ProfileError::OptionalNotAllowed { .. }));
    }

    #[test]
    fn duplicate_optional_component_is_rejected() {
        let error = manifest()
            .resolve(Some("amnezia"), [Component::Mtproto, Component::Mtproto])
            .unwrap_err();
        assert!(matches!(error, ProfileError::DuplicateOptional { .. }));
    }

    #[test]
    fn invalid_manifest_schema_is_rejected() {
        let source = MANIFEST.replace("\"schema_version\": 1", "\"schema_version\": 2");
        assert!(matches!(
            ProfileManifest::from_json(&source),
            Err(ProfileError::UnsupportedSchema(2))
        ));
    }
}
