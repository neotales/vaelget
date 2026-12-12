//! Windows Registry execution (`winreg` on live Windows; isolated
//! `<registry_root>/registry.json` in sandbox/cross-platform mode) with exact
//! pre-mutation snapshots for rollback and uninstall.

#[cfg(windows)]
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vaelget_core::{CoreError, Outcome};
use vaelget_manifest::{RegistryHive, RegistryValueData};

use crate::safety::{atomic_write_bytes, ensure_root_dir};

/// Recorded state for a newly created subkey (`kind = "reg_key"`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegKeyRecord {
    /// Target hive.
    pub hive: RegistryHive,
    /// Full subkey path.
    pub subkey: String,
    /// Whether this operation uses the sandbox JSON store vs live Windows registry.
    pub sandbox_file: Option<String>,
}

/// Recorded state for a registry value write (`kind = "reg_value"`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegValueRecord {
    /// Target hive.
    pub hive: RegistryHive,
    /// Target subkey.
    pub subkey: String,
    /// Value name (`""` for default value).
    pub name: String,
    /// Whether a value previously existed before this write.
    pub existed: bool,
    /// Previous value payload when `existed == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_value: Option<RegistryValueData>,
    /// Sandbox JSON file path when running in sandbox/non-Windows mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_file: Option<String>,
}

/// Result of applying a single `SetRegistryValue`.
pub struct AppliedRegistryWrite {
    /// Any newly created subkeys (in parent-to-child order).
    pub created_keys: Vec<RegKeyRecord>,
    /// Value snapshot for exact reversal.
    pub value_record: RegValueRecord,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct VirtualRegistryStore {
    /// `<HIVE>\<subkey>` -> `{ value_name -> RegistryValueData }`
    keys: BTreeMap<String, BTreeMap<String, RegistryValueData>>,
}

/// Applies a [`RegistryValueData`] write and snapshots prior state for exact reversal.
pub fn apply_registry_value(
    hive: RegistryHive,
    subkey: &str,
    name: &str,
    value: &RegistryValueData,
    overwrite: bool,
    registry_dir: &Path,
    use_live_windows: bool,
) -> Outcome<AppliedRegistryWrite> {
    if use_live_windows {
        #[cfg(windows)]
        {
            return apply_live_windows(hive, subkey, name, value, overwrite);
        }
        #[cfg(not(windows))]
        {
            return Err(CoreError::Unsupported(
                "live Windows registry is only available on Windows",
            ));
        }
    }

    let mut created_dirs = Vec::new();
    ensure_root_dir(registry_dir, &mut created_dirs)?;
    let store_path = registry_dir.join("registry.json");
    let mut store: VirtualRegistryStore = if store_path.is_file() {
        let raw = fs::read_to_string(&store_path)?;
        serde_json::from_str(&raw)
            .map_err(|e| CoreError::Installer(format!("corrupt sandbox registry.json: {e}")))?
    } else {
        VirtualRegistryStore::default()
    };

    let mut created_keys = Vec::new();
    let segments: Vec<&str> = subkey.split('\\').collect();
    for i in 1..=segments.len() {
        let prefix = segments[..i].join("\\");
        let full_key = format!("{}\\{prefix}", hive.as_str());
        if let std::collections::btree_map::Entry::Vacant(e) = store.keys.entry(full_key) {
            e.insert(BTreeMap::new());
            created_keys.push(RegKeyRecord {
                hive,
                subkey: prefix,
                sandbox_file: Some(store_path.to_string_lossy().into_owned()),
            });
        }
    }

    let full_key = format!("{}\\{subkey}", hive.as_str());
    let key_map = store
        .keys
        .get_mut(&full_key)
        .ok_or_else(|| CoreError::Installer("missing virtual registry key".to_owned()))?;

    let prev_value = key_map.get(name).cloned();
    if prev_value.is_some() && !overwrite {
        return Err(CoreError::Installer(format!(
            "registry value {}\\{subkey}\\{name} already exists and overwrite=false",
            hive.as_str()
        )));
    }
    let existed = prev_value.is_some();
    key_map.insert(name.to_owned(), value.clone());

    let encoded = serde_json::to_vec_pretty(&store)
        .map_err(|e| CoreError::Installer(format!("failed to serialize sandbox registry: {e}")))?;
    let _ = atomic_write_bytes(&store_path, &encoded, false, true)?;

    Ok(AppliedRegistryWrite {
        created_keys,
        value_record: RegValueRecord {
            hive,
            subkey: subkey.to_owned(),
            name: name.to_owned(),
            existed,
            prev_value,
            sandbox_file: Some(store_path.to_string_lossy().into_owned()),
        },
    })
}

/// Restores or deletes a registry value from its [`RegValueRecord`].
pub fn revert_registry_value(rec: &RegValueRecord) -> Outcome<()> {
    if let Some(ref file_str) = rec.sandbox_file {
        let path = PathBuf::from(file_str);
        if !path.is_file() {
            return Ok(());
        }
        let raw = fs::read_to_string(&path)?;
        let mut store: VirtualRegistryStore = serde_json::from_str(&raw)
            .map_err(|e| CoreError::Installer(format!("corrupt sandbox registry.json: {e}")))?;
        let full_key = format!("{}\\{}", rec.hive.as_str(), rec.subkey);
        if let Some(map) = store.keys.get_mut(&full_key) {
            if rec.existed {
                if let Some(ref prev) = rec.prev_value {
                    map.insert(rec.name.clone(), prev.clone());
                }
            } else {
                map.remove(&rec.name);
            }
        }
        let encoded = serde_json::to_vec_pretty(&store)
            .map_err(|e| CoreError::Installer(format!("serialize sandbox registry: {e}")))?;
        let _ = atomic_write_bytes(&path, &encoded, false, true)?;
        return Ok(());
    }

    #[cfg(windows)]
    {
        revert_live_windows_value(rec)
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

/// Deletes a newly created subkey ONLY if empty (never deletes non-empty keys).
pub fn revert_registry_key(rec: &RegKeyRecord) -> Outcome<()> {
    if let Some(ref file_str) = rec.sandbox_file {
        let path = PathBuf::from(file_str);
        if !path.is_file() {
            return Ok(());
        }
        let raw = fs::read_to_string(&path)?;
        let mut store: VirtualRegistryStore = serde_json::from_str(&raw)
            .map_err(|e| CoreError::Installer(format!("corrupt sandbox registry.json: {e}")))?;
        let full_key = format!("{}\\{}", rec.hive.as_str(), rec.subkey);
        let child_prefix = format!("{full_key}\\");
        let has_children = store.keys.keys().any(|k| k.starts_with(&child_prefix));
        let has_values = store.keys.get(&full_key).is_some_and(|m| !m.is_empty());
        if !has_children && !has_values {
            store.keys.remove(&full_key);
            let encoded = serde_json::to_vec_pretty(&store)
                .map_err(|e| CoreError::Installer(format!("serialize sandbox registry: {e}")))?;
            let _ = atomic_write_bytes(&path, &encoded, false, true)?;
        }
        return Ok(());
    }

    #[cfg(windows)]
    {
        revert_live_windows_key(rec)
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

#[cfg(windows)]
fn apply_live_windows(
    hive: RegistryHive,
    subkey: &str,
    name: &str,
    value: &RegistryValueData,
    overwrite: bool,
) -> Outcome<AppliedRegistryWrite> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, RegType};

    let root = match hive {
        RegistryHive::Hkcu => RegKey::predef(HKEY_CURRENT_USER),
        RegistryHive::Hklm => RegKey::predef(HKEY_LOCAL_MACHINE),
    };

    let mut created_keys = Vec::new();
    let segments: Vec<&str> = subkey.split('\\').collect();
    for i in 1..=segments.len() {
        let prefix = segments[..i].join("\\");
        if root.open_subkey_with_flags(&prefix, KEY_READ).is_err() {
            let _ = root.create_subkey(&prefix)?;
            created_keys.push(RegKeyRecord {
                hive,
                subkey: prefix,
                sandbox_file: None,
            });
        }
    }

    let key = root.open_subkey_with_flags(subkey, KEY_READ | KEY_WRITE)?;
    let prev_value = match key.get_raw_value(name) {
        Ok(raw) => {
            if !overwrite {
                return Err(CoreError::Installer(format!(
                    "registry value {}\\{subkey}\\{name} already exists and overwrite=false",
                    hive.as_str()
                )));
            }
            Some(decode_winreg_raw(&raw, RegType::REG_SZ)?)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(CoreError::Io(e)),
    };
    let existed = prev_value.is_some();

    write_winreg_value(&key, name, value)?;

    Ok(AppliedRegistryWrite {
        created_keys,
        value_record: RegValueRecord {
            hive,
            subkey: subkey.to_owned(),
            name: name.to_owned(),
            existed,
            prev_value,
            sandbox_file: None,
        },
    })
}

#[cfg(windows)]
fn write_winreg_value(key: &winreg::RegKey, name: &str, value: &RegistryValueData) -> Outcome<()> {
    use winreg::RegValue;
    use winreg::enums::{REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ};

    match value {
        RegistryValueData::String(s) => key.set_value(name, s)?,
        RegistryValueData::ExpandString(s) => {
            let mut wide: Vec<u16> = s.encode_utf16().collect();
            wide.push(0);
            let bytes: Vec<u8> = wide.into_iter().flat_map(|w| w.to_le_bytes()).collect();
            key.set_raw_value(
                name,
                &RegValue {
                    bytes: Cow::Owned(bytes),
                    vtype: REG_EXPAND_SZ,
                },
            )?;
        }
        RegistryValueData::Dword(d) => key.set_value(name, d)?,
        RegistryValueData::Qword(q) => key.set_value(name, q)?,
        RegistryValueData::MultiString(items) => key.set_value(name, items)?,
        RegistryValueData::Binary(bytes) => {
            key.set_raw_value(
                name,
                &RegValue {
                    bytes: Cow::Owned(bytes.clone()),
                    vtype: REG_BINARY,
                },
            )?;
        }
    }
    let _ = (REG_DWORD, REG_MULTI_SZ, REG_QWORD, REG_SZ);
    Ok(())
}

#[cfg(windows)]
fn decode_winreg_raw(
    raw: &winreg::RegValue,
    _unused: winreg::enums::RegType,
) -> Outcome<RegistryValueData> {
    use winreg::enums::{REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ};
    match raw.vtype {
        REG_SZ => Ok(RegistryValueData::String(decode_utf16_single(&raw.bytes))),
        REG_EXPAND_SZ => Ok(RegistryValueData::ExpandString(decode_utf16_single(
            &raw.bytes,
        ))),
        REG_DWORD if raw.bytes.len() == 4 => Ok(RegistryValueData::Dword(u32::from_le_bytes(
            raw.bytes[..4].try_into().unwrap(),
        ))),
        REG_QWORD if raw.bytes.len() == 8 => Ok(RegistryValueData::Qword(u64::from_le_bytes(
            raw.bytes[..8].try_into().unwrap(),
        ))),
        REG_MULTI_SZ => {
            let words: Vec<u16> = raw
                .bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|[a, b]| u16::from_le_bytes([*a, *b]))
                .collect();
            let list = words
                .split(|&w| w == 0)
                .filter(|s| !s.is_empty())
                .map(String::from_utf16_lossy)
                .collect();
            Ok(RegistryValueData::MultiString(list))
        }
        REG_BINARY => Ok(RegistryValueData::Binary(raw.bytes.to_vec())),
        _ => Ok(RegistryValueData::Binary(raw.bytes.to_vec())),
    }
}

#[cfg(windows)]
fn decode_utf16_single(bytes: &[u8]) -> String {
    let words: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[a, b]| u16::from_le_bytes([*a, *b]))
        .take_while(|&w| w != 0)
        .collect();
    String::from_utf16_lossy(&words)
}

#[cfg(windows)]
fn revert_live_windows_value(rec: &RegValueRecord) -> Outcome<()> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_WRITE};
    let root = match rec.hive {
        RegistryHive::Hkcu => RegKey::predef(HKEY_CURRENT_USER),
        RegistryHive::Hklm => RegKey::predef(HKEY_LOCAL_MACHINE),
    };
    let key = match root.open_subkey_with_flags(&rec.subkey, KEY_WRITE) {
        Ok(k) => k,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(CoreError::Io(e)),
    };
    if rec.existed {
        if let Some(ref prev) = rec.prev_value {
            write_winreg_value(&key, &rec.name, prev)?;
        }
    } else {
        match key.delete_value(&rec.name) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(CoreError::Io(e)),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn revert_live_windows_key(rec: &RegKeyRecord) -> Outcome<()> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    let root = match rec.hive {
        RegistryHive::Hkcu => RegKey::predef(HKEY_CURRENT_USER),
        RegistryHive::Hklm => RegKey::predef(HKEY_LOCAL_MACHINE),
    };
    // `delete_subkey` fails safely if the key still has subkeys or values; ignore NotFound / non-empty.
    let _ = root.delete_subkey(&rec.subkey);
    Ok(())
}
