//! Port of `config/config.go` (types, options, loading, validation), `config/yaml.go`
//! (`DSN` / `Format` YAML decoding), `config/viewpoints.go` and `config/templates.go`.

use crate::error::{Result, Wrap, go_err};
use crate::gopath;
use crate::lint::Lint;
use crate::version;
use crate::yaml::interpolate::EnvLookup;
use schema_rs::Dict;
use std::collections::BTreeMap;

/// Go `config.DefaultDocPath`.
pub const DEFAULT_DOC_PATH: &str = "dbdoc";
/// Go `config.DefaultConfigFilePaths`.
pub const DEFAULT_CONFIG_FILE_PATHS: [&str; 4] =
    [".tbls.yml", "tbls.yml", ".tbls.yaml", "tbls.yaml"];
/// Go `config.DefaultERFormat`.
pub const DEFAULT_ER_FORMAT: &str = "svg";
/// Go `config.SupportERFormat`.
pub const SUPPORT_ER_FORMAT: [&str; 4] = ["png", "jpg", "svg", "mermaid"];
/// Go `config.SchemaFileName`.
pub const SCHEMA_FILE_NAME: &str = "schema.json";
/// Go `config.DefaultERDistance`.
pub const DEFAULT_ER_DISTANCE: i64 = 1;
/// Go `version.Version` of the reference build (checked by `requiredVersion`).
pub const TBLS_VERSION: &str = "1.97.1";

/// Go `config.Config`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Config {
    pub name: String,
    pub desc: String,
    pub labels: Vec<String>,
    pub dsn: Dsn,
    /// Directory of schema document.
    pub doc_path: String,
    pub format: Format,
    pub er: Er,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    /// Go `int`.
    pub distance: i64,
    pub lint: Lint,
    pub lint_exclude: Vec<String>,
    pub viewpoints: Vec<Viewpoint>,
    pub relations: Vec<AdditionalRelation>,
    pub comments: Vec<AdditionalComment>,
    pub dict: Dict,
    pub templates: Templates,
    pub detect_virtual_relations: DetectVirtualRelations,
    pub base_url: String,
    pub required_version: String,
    pub disable_output_schema: bool,
    pub merged_dict: Dict,
    /// Go `includeLabels` (unexported; set by [`ConfigOption::IncludeLabels`]).
    pub(crate) include_labels: Vec<String>,
    /// Path of config file.
    pub path: String,
    /// Go `root` (unexported): directory the default config files are looked up in.
    pub(crate) root: String,
    /// An escaped run ([`crate::argbytes`]): the config path, `TBLS_DSN` and
    /// `TBLS_DOC_PATH` may hold escapes for bytes that are not UTF-8.
    pub(crate) escaped: bool,
}

/// Go `config.DSN`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dsn {
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub tls: Option<Tls>,
}

/// Go `config.TLS`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tls {
    pub ca: String,
    pub cert: String,
    pub key: String,
    pub verify: String,
}

/// Go `config.Format`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Format {
    pub adjust: bool,
    pub sort: bool,
    pub number: bool,
    pub show_only_first_paragraph: bool,
    pub hide_columns_without_values: Vec<String>,
}

/// Go `config.ER`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Er {
    pub skip: bool,
    pub format: String,
    pub comment: bool,
    pub hide_def: bool,
    pub show_column_types: Option<ShowColumnTypes>,
    /// Go `*int`.
    pub distance: Option<i64>,
    pub font: String,
}

/// Go `config.ShowColumnTypes`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShowColumnTypes {
    pub related: bool,
    pub primary: bool,
}

/// Go `config.AdditionalRelation`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdditionalRelation {
    pub table: String,
    pub columns: Vec<String>,
    pub cardinality: String,
    pub parent_table: String,
    pub parent_columns: Vec<String>,
    pub parent_cardinality: String,
    pub def: String,
    pub r#override: bool,
}

/// Go `config.AdditionalComment`. Go's maps iterate in random order; they are sorted here
/// (see `ModifySchema` for where the order could matter).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdditionalComment {
    pub table: String,
    pub table_comment: String,
    pub column_comments: BTreeMap<String, String>,
    pub column_labels: BTreeMap<String, Vec<String>>,
    pub index_comments: BTreeMap<String, String>,
    pub constraint_comments: BTreeMap<String, String>,
    pub trigger_comments: BTreeMap<String, String>,
    pub labels: Vec<String>,
}

/// Go `config.DetectVirtualRelations`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DetectVirtualRelations {
    pub enabled: bool,
    pub strategy: String,
}

/// Go `config.Viewpoint` (`viewpoints.go`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Viewpoint {
    pub id: String,
    pub name: String,
    pub desc: String,
    pub labels: Vec<String>,
    pub tables: Vec<String>,
    pub groups: Vec<ViewpointGroup>,
    /// Go `int`.
    pub distance: i64,
}

/// Go `config.ViewpointGroup`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ViewpointGroup {
    pub name: String,
    pub desc: String,
    pub labels: Vec<String>,
    pub tables: Vec<String>,
    pub color: String,
}

/// Go `config.Templates` (`templates.go`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Templates {
    pub md: MdTemplates,
    pub dot: DotTemplates,
    pub puml: PumlTemplates,
    pub mermaid: MermaidTemplates,
}

/// Go `config.MD`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MdTemplates {
    pub index: String,
    pub table: String,
    pub viewpoint: String,
    pub r#enum: String,
}

/// Go `config.Dot`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DotTemplates {
    pub schema: String,
    pub table: String,
}

/// Go `config.PUML`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PumlTemplates {
    pub schema: String,
    pub table: String,
}

/// Go `config.Mermaid`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MermaidTemplates {
    pub schema: String,
    pub table: String,
}

/// Go `config.Option` (the `func(*Config) error` constructors `DSNURL`, `DocPath`, ...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigOption {
    /// `DSNURL(dsn)`: sets `dsn.url`.
    DsnUrl(String),
    /// `DocPath(p)`: sets `doc_path`.
    DocPath(String),
    /// `Adjust(b)`: sets `format.adjust` when true.
    Adjust(bool),
    /// `Sort(b)`: sets `format.sort` when true.
    Sort(bool),
    /// `ERSkip(b)`: sets `er.skip`.
    ErSkip(bool),
    /// `ERFormat(f)`: sets `er.format` when non-empty.
    ErFormat(String),
    /// `Distance(d)`: sets `distance`.
    Distance(i64),
    /// `BaseURL(u)`: sets `base_url` when non-empty.
    BaseUrl(String),
    /// `Include(i)`: sets `include` when non-empty.
    Include(Vec<String>),
    /// `Exclude(e)`: sets `exclude` when non-empty.
    Exclude(Vec<String>),
    /// `IncludeLabels(l)`: sets the unexported `includeLabels` when non-empty.
    IncludeLabels(Vec<String>),
}

impl ConfigOption {
    fn apply(&self, c: &mut Config) {
        match self {
            ConfigOption::DsnUrl(d) => c.dsn.url = d.clone(),
            ConfigOption::DocPath(p) => c.doc_path = p.clone(),
            ConfigOption::Adjust(b) => {
                if *b {
                    c.format.adjust = true;
                }
            }
            ConfigOption::Sort(b) => {
                if *b {
                    c.format.sort = true;
                }
            }
            ConfigOption::ErSkip(b) => c.er.skip = *b,
            ConfigOption::ErFormat(f) => {
                if !f.is_empty() {
                    c.er.format = f.clone();
                }
            }
            ConfigOption::Distance(d) => c.distance = *d,
            ConfigOption::BaseUrl(u) => {
                if !u.is_empty() {
                    c.base_url = u.clone();
                }
            }
            ConfigOption::Include(i) => {
                if !i.is_empty() {
                    c.include = i.clone();
                }
            }
            ConfigOption::Exclude(e) => {
                if !e.is_empty() {
                    c.exclude = e.clone();
                }
            }
            ConfigOption::IncludeLabels(l) => {
                if !l.is_empty() {
                    c.include_labels = l.clone();
                }
            }
        }
    }
}

/// [`process_env`] for an escaped run ([`crate::argbytes`]): the same lookup (values are
/// always in the escape convention).
pub fn process_env_escaped(key: &str) -> Result<Option<String>> {
    process_env(key)
}

/// `os.LookupEnv` on the process environment, as a Go string in the escape convention of
/// [`crate::argbytes`] (collision-free: bytes that are not UTF-8 and real U+10FF80..U+10FFFF
/// are escapes). Valid UTF-8 without such a character, the usual value, is unchanged. The
/// [`EnvLookup`] contract: [`Config::load_environ_with_env`] turns `TBLS_DSN` and
/// `TBLS_DOC_PATH` back into text outside an escaped run, and the config file expansion
/// reads the bytes the escapes stand for.
pub fn process_env(key: &str) -> Result<Option<String>> {
    Ok(std::env::var_os(key).and_then(|v| crate::argbytes::escape_os(&v)))
}

/// `os.Getenv` (unset reads as "").
fn getenv(env: EnvLookup<'_>, key: &str) -> Result<String> {
    Ok(env(key)?.unwrap_or_default())
}

impl Config {
    /// Go `config.New()`: an empty config with defaults set.
    pub fn new() -> Result<Config> {
        let mut c = Config::default();
        c.set_default();
        Ok(c)
    }

    /// The unexported `includeLabels` (set by [`ConfigOption::IncludeLabels`]).
    pub fn include_labels(&self) -> &[String] {
        &self.include_labels
    }

    /// Set the unexported `includeLabels` (as Go tests do).
    pub fn set_include_labels(&mut self, l: Vec<String>) {
        self.include_labels = l;
    }

    /// Set the unexported `root` the default config files are looked up in (Go tests).
    pub fn set_root(&mut self, root: impl Into<String>) {
        self.root = root.into();
    }

    /// Go `Load`: config file, environment, options, defaults, validation.
    pub fn load(&mut self, config_path: &str, options: &[ConfigOption]) -> Result<()> {
        if self.escaped {
            return self.load_with_env(config_path, options, &process_env_escaped);
        }
        self.load_with_env(config_path, options, &process_env)
    }

    /// Start an escaped run ([`crate::argbytes`]): `config_path` and the options may hold
    /// escapes, the config file is read from the bytes they stand for, and `TBLS_DSN` /
    /// `TBLS_DOC_PATH` keep their escapes. The config file's text never holds escapes (Go's
    /// YAML lexer reads `[]rune(string(in))`, so its own real U+10FF80..U+10FFFF stay text):
    /// error texts that quote it escape those characters ([`crate::argbytes::escape_str`])
    /// and the caller turns every escape back into its byte.
    pub fn set_escaped(&mut self) {
        self.escaped = true;
    }

    /// Whether this is an escaped run ([`Config::set_escaped`]).
    pub fn escaped(&self) -> bool {
        self.escaped
    }

    /// [`Config::load`] with an explicit environment lookup.
    pub fn load_with_env(
        &mut self,
        config_path: &str,
        options: &[ConfigOption],
        env: EnvLookup<'_>,
    ) -> Result<()> {
        self.load_config_file_with_env(config_path, env)?;
        self.load_environ_with_env(env)?;
        self.load_option(options)?;
        self.set_default();
        self.validate()?;
        Ok(())
    }

    /// Go `LoadOption`.
    pub fn load_option(&mut self, options: &[ConfigOption]) -> Result<()> {
        for o in options {
            o.apply(self);
        }
        Ok(())
    }

    /// Go `setDefault`.
    pub(crate) fn set_default(&mut self) {
        if self.doc_path.is_empty() {
            self.doc_path = DEFAULT_DOC_PATH.to_string();
        }
        if self.er.format.is_empty() {
            self.er.format = DEFAULT_ER_FORMAT.to_string();
        }
        if self.er.distance.is_none() {
            self.er.distance = Some(DEFAULT_ER_DISTANCE);
        }
    }

    /// Go `checkVersion(sv)`.
    pub fn check_version(&self, sv: &str) -> Result<()> {
        if sv == "dev" || self.required_version.is_empty() {
            return Ok(());
        }
        let cons = version::Constraints::new(&self.required_version)?;
        let v = version::Version::parse(sv)?;
        if !cons.check(&v) {
            return Err(go_err(format!(
                "the required tbls version for the configuration is '{}'. however, the running tbls version is '{}'",
                self.required_version, sv
            )));
        }
        Ok(())
    }

    /// Go `validate`.
    pub fn validate(&self) -> Result<()> {
        self.check_version(TBLS_VERSION)?;
        if !SUPPORT_ER_FORMAT.contains(&self.er.format.as_str()) {
            return Err(go_err(format!("unsupported ER format: {}", self.er.format)));
        }
        let mut seen_ids: BTreeMap<&str, usize> = BTreeMap::new();
        let mut seen_names: BTreeMap<String, usize> = BTreeMap::new();
        for (i, v) in self.viewpoints.iter().enumerate() {
            if v.name.is_empty() {
                return Err(go_err(format!("viewpoints[{i}] name is required")));
            }
            if v.desc.is_empty() {
                return Err(go_err(format!("viewpoints[{i}] description is required")));
            }
            if !v.id.is_empty() {
                if v.id.contains(['/', '\\']) {
                    return Err(go_err(format!(
                        "viewpoints[{i}] id '{}' must not contain path separators ('/' or '\\')",
                        v.id
                    )));
                }
                if let Some(j) = seen_ids.get(v.id.as_str()) {
                    return Err(go_err(format!(
                        "viewpoints[{i}] id '{}' is duplicated with viewpoints[{j}]",
                        v.id
                    )));
                }
                seen_ids.insert(&v.id, i);
            }
            let name = schema_rs::viewpoint_name(&v.id, i as i64);
            if let Some(j) = seen_names.get(&name) {
                return Err(go_err(format!(
                    "viewpoints[{i}] output name '{name}' conflicts with viewpoints[{j}]"
                )));
            }
            seen_names.insert(name, i);
            for (j, g) in v.groups.iter().enumerate() {
                if g.name.is_empty() {
                    return Err(go_err(format!(
                        "viewpoints[{i}].groups[{j}] name is required"
                    )));
                }
                if g.desc.is_empty() {
                    return Err(go_err(format!(
                        "viewpoints[{i}].groups[{j}] description is required"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Go `LoadEnviron` (`TBLS_DSN`, `TBLS_DOC_PATH`).
    pub fn load_environ(&mut self) -> Result<()> {
        self.load_environ_with_env(&process_env)
    }

    /// [`Config::load_environ`] with an explicit environment lookup.
    pub fn load_environ_with_env(&mut self, env: EnvLookup<'_>) -> Result<()> {
        // Outside an escaped run the values are text (the front door starts an escaped run
        // when either is not UTF-8).
        let text = |v: String| {
            if self.escaped {
                v
            } else {
                crate::argbytes::to_utf8(&v).unwrap_or_else(|| crate::argbytes::lossy(&v))
            }
        };
        let dsn = text(getenv(env, "TBLS_DSN")?);
        if !dsn.is_empty() {
            self.dsn.url = dsn;
        }
        let doc_path = text(getenv(env, "TBLS_DOC_PATH")?);
        if !doc_path.is_empty() {
            self.doc_path = doc_path;
        }
        Ok(())
    }

    /// Go `LoadConfigFile`: read `path`, or the one default config file found in the
    /// current directory when `path` is empty and `TBLS_DSN` is unset.
    pub fn load_config_file(&mut self, path: &str) -> Result<()> {
        self.load_config_file_with_env(path, &process_env)
    }

    /// [`Config::load_config_file`] with an explicit environment lookup.
    pub fn load_config_file_with_env(&mut self, path: &str, env: EnvLookup<'_>) -> Result<()> {
        let mut path = path.to_string();
        if path.is_empty() && getenv(env, "TBLS_DSN")?.is_empty() {
            let mut paths = Vec::new();
            for p in DEFAULT_CONFIG_FILE_PATHS {
                let full = gopath::join(&self.root, p);
                if let Ok(m) = std::fs::metadata(&full)
                    && !m.is_dir()
                {
                    paths.push(p);
                }
            }
            if paths.is_empty() {
                return Ok(());
            }
            if paths.len() > 1 {
                return Err(go_err(format!(
                    "duplicate config file [{}]",
                    paths.join(", ")
                )));
            }
            path = paths[0].to_string();
        }
        if path.is_empty() {
            return Ok(());
        }
        let full_path =
            gopath::abs(&path).map_err(|e| e.wrap_prefix("failed to load config file"))?;
        let clean = gopath::clean(&full_path);
        let buf = if self.escaped {
            gopath::read_file_at(&clean, &crate::argbytes::os_path(&clean))
        } else {
            gopath::read_file(&clean)
        }
        .map_err(|e| e.wrap_prefix("failed to load config file"))?;
        self.path = clean;
        self.load_config_with_env(&buf, env)
    }

    /// Go `LoadConfig`: expand environment variables, decode the YAML over this config,
    /// then merge `dict` into `merged_dict`.
    pub fn load_config(&mut self, input: &[u8]) -> Result<()> {
        self.load_config_with_env(input, &process_env)
    }

    /// [`Config::load_config`] with an explicit environment lookup.
    pub fn load_config_with_env(&mut self, input: &[u8], env: EnvLookup<'_>) -> Result<()> {
        // Go's lexer reads `[]rune(string(in))`: every invalid byte becomes U+FFFD.
        let src = gojson::go_string_lossy(input);
        let expanded = crate::yaml::expand::expand_yaml(&src, env)?;
        crate::yaml::decode::decode_config(&expanded, self)?;
        let d = self.dict.dump();
        self.merged_dict.merge(d);
        Ok(())
    }

    /// Go `SchemaFilePath` (`filepath.Join(DocPath, "schema.json")`).
    pub fn schema_file_path(&self) -> String {
        gopath::join(&self.doc_path, SCHEMA_FILE_NAME)
    }

    /// Go `NeedToGenerateERImages`.
    pub fn need_to_generate_er_images(&self) -> bool {
        if self.er.skip {
            return false;
        }
        if self.er.format == "mermaid" {
            return false;
        }
        true
    }

    /// Go `MaskedDSN`: the DSN with its password replaced by `*****`.
    /// In an escaped run the DSN and the result hold escapes for Go's bytes
    /// ([`crate::argbytes`]).
    pub fn masked_dsn(&self) -> Result<String> {
        if self.escaped {
            let b = crate::argbytes::unescape(&self.dsn.url);
            // Error texts quote the URL with strconv.Quote: plain text.
            return crate::gourl::masked_dsn(&b).map(|m| crate::argbytes::escape_bytes(&m));
        }
        crate::gourl::masked_dsn(self.dsn.url.as_bytes()).map(|m| {
            String::from_utf8(m).unwrap_or_else(|e| crate::argbytes::escape_bytes(e.as_bytes()))
        })
    }
}
