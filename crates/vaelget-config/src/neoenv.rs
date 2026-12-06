//! Native Neoenv v1 tool-only profile parser.

use super::*;

fn format_version() -> u32 {
    1
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[serde(default = "format_version")]
    format_version: u32,
    #[serde(default)]
    tools: Vec<NeoenvTool>,
}

/// Native `[[tools]]` / YAML `tools: [...]` declaration.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NeoenvTool {
    /// Unique tool identifier.
    #[serde(deserialize_with = "strict_string")]
    pub id: String,
    /// Exact version string.
    #[serde(deserialize_with = "strict_string")]
    pub version: String,
    /// Provider name (omission indicates explicit-url).
    #[serde(default, deserialize_with = "present_string")]
    pub provider: Option<String>,
    /// Explicit download URL.
    #[serde(default, deserialize_with = "present_string")]
    pub url: Option<String>,
    /// Expected SHA-256 hex digest.
    #[serde(default, deserialize_with = "present_string")]
    pub sha256: Option<String>,
    /// GitHub release configuration.
    #[serde(default, deserialize_with = "present")]
    pub github_release: Option<NeoenvGithubRelease>,
    /// GitLab release configuration.
    #[serde(default, deserialize_with = "present")]
    pub gitlab_release: Option<NeoenvGitlabRelease>,
    /// Aqua package configuration.
    #[serde(default, deserialize_with = "present")]
    pub aqua: Option<NeoenvAqua>,
    /// npm package configuration.
    #[serde(default, deserialize_with = "present")]
    pub npm: Option<NeoenvNpm>,
    /// .NET tool configuration.
    #[serde(default, deserialize_with = "present")]
    pub dotnet_tool: Option<NeoenvDotnetTool>,
    /// Go module configuration.
    #[serde(default, deserialize_with = "present")]
    pub go_module: Option<NeoenvGoModule>,
    /// RubyGems configuration.
    #[serde(default, deserialize_with = "present")]
    pub ruby_gems: Option<NeoenvRubyGems>,
    /// Binary names.
    #[serde(default, deserialize_with = "string_list")]
    pub binaries: Vec<String>,
    /// Relative binary path.
    #[serde(default, deserialize_with = "present_string")]
    pub binpath: Option<String>,
    /// Relative binary directory.
    #[serde(default, deserialize_with = "present_string")]
    pub bindir: Option<String>,
    /// Per-platform overrides.
    #[serde(default)]
    pub platforms: Vec<NeoenvPlatform>,
}

/// Native GitHub release selector.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NeoenvGithubRelease {
    /// `owner/repo` slug.
    #[serde(deserialize_with = "strict_string")]
    pub repository: String,
    /// Asset template or filename.
    #[serde(default, deserialize_with = "present_string")]
    pub asset: Option<String>,
    /// Checksum asset filename.
    #[serde(default, deserialize_with = "present_string")]
    pub checksum_asset: Option<String>,
    /// Inert filter expression (never compiled as regex).
    #[serde(default, deserialize_with = "present_string")]
    pub grep: Option<String>,
}

/// Native per-platform override.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NeoenvPlatform {
    /// OS name.
    #[serde(default, deserialize_with = "present_string")]
    pub os: Option<String>,
    /// Architecture name.
    #[serde(default, deserialize_with = "present_string")]
    pub arch: Option<String>,
    /// Override download URL.
    #[serde(default, deserialize_with = "present_string")]
    pub url: Option<String>,
    /// Override SHA-256 digest.
    #[serde(default, deserialize_with = "present_string")]
    pub sha256: Option<String>,
    /// Override binary names.
    #[serde(default, deserialize_with = "optional_string_list")]
    pub binaries: Option<Vec<String>>,
    /// Override binary path.
    #[serde(default, deserialize_with = "present_string")]
    pub binpath: Option<String>,
    /// Override binary directory.
    #[serde(default, deserialize_with = "present_string")]
    pub bindir: Option<String>,
    /// Override asset filename.
    #[serde(default, deserialize_with = "present_string")]
    pub asset: Option<String>,
    /// Inert filter expression.
    #[serde(default, deserialize_with = "present_string")]
    pub grep: Option<String>,
}

fn optional_string_list<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error> {
    string_list(deserializer).map(Some)
}

fn gitlab_host() -> String {
    "gitlab.com".into()
}

/// Native GitLab release declaration.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NeoenvGitlabRelease {
    /// GitLab namespace.
    #[serde(deserialize_with = "strict_string")]
    pub namespace: String,
    /// GitLab project.
    #[serde(deserialize_with = "strict_string")]
    pub project: String,
    /// GitLab hostname.
    #[serde(default = "gitlab_host", deserialize_with = "strict_string")]
    pub host: String,
    /// Asset pattern.
    #[serde(deserialize_with = "strict_string")]
    pub asset: String,
    /// Inert filter expression.
    #[serde(default, deserialize_with = "present_string")]
    pub grep: Option<String>,
}

macro_rules! native_strings {
    ($name:ident { $($field:ident),+ }) => {
        /// Native provider declaration, retained as inert data without resolution.
        #[derive(Clone, Debug, Deserialize, PartialEq)]
        #[serde(deny_unknown_fields)]
        pub struct $name { $(
            /// Provider field value.
            #[serde(deserialize_with = "strict_string")]
            pub $field: String,
        )+ }
    };
}
native_strings!(NeoenvAqua {
    endpoint,
    registry_revision,
    package,
    manifest_sha256
});
native_strings!(NeoenvNpm { endpoint, package });
native_strings!(NeoenvDotnetTool {
    source,
    endpoint,
    package
});
native_strings!(NeoenvGoModule {
    source,
    endpoint,
    module,
    go_sum
});
native_strings!(NeoenvRubyGems { endpoint, gem });

/// Parse and validate the native Neoenv v1 tool-only profile in declaration order.
pub fn parse_neoenv_tools(input: &str, format: Format) -> Outcome<Vec<NeoenvTool>> {
    let document: Document = parse(input, format)?;
    if document.format_version != 1 {
        return Err(invalid("only Neoenv format_version 1 is supported"));
    }
    if document.tools.len() > MAX_ENTRIES {
        return Err(invalid("tool list exceeds 1024 entries"));
    }
    let mut ids = std::collections::BTreeSet::new();
    for tool in &document.tools {
        if !atom(&tool.id) || !text(&tool.version) || !ids.insert(&tool.id) {
            return Err(invalid("invalid or duplicate Neoenv tool ID or version"));
        }
        if tool.binaries.len() > 64
            || tool.platforms.len() > 64
            || tool.platforms.iter().any(|platform| {
                platform
                    .binaries
                    .as_ref()
                    .is_some_and(|binaries| binaries.len() > 64)
            })
        {
            return Err(invalid("tool exceeds binary or platform bounds"));
        }
    }
    Ok(document.tools)
}
