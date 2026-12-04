// SPDX-License-Identifier: Apache-2.0

//! Zeroizing printer access code credentials and macOS Keychain storage.

use std::collections::HashMap;
use std::fmt;
use std::sync::RwLock;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::PrintError;

/// Default macOS Keychain service name for OwO Print printer access codes.
pub const DEFAULT_KEYCHAIN_SERVICE: &str = "dev.owo-workshop.owo-print";

const MAX_ACCESS_CODE_LEN: usize = 32;
const MAX_SERIAL_LEN: usize = 64;
const BAMBU_LAN_CODE_LEN: usize = 8;

/// Secret printer LAN Access Code. Zeroized on drop, never displayed or serialized.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AccessCode(String);

impl fmt::Debug for AccessCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessCode(\"[REDACTED]\")")
    }
}

impl AccessCode {
    /// Validates and wraps a raw access code string, zeroizing the buffer on failure.
    pub fn new(mut raw: String) -> Result<Self, PrintError> {
        if raw.is_empty() {
            raw.zeroize();
            return Err(PrintError::InvalidAccessCode(
                "access code must not be empty".to_owned(),
            ));
        }
        if raw.len() > MAX_ACCESS_CODE_LEN {
            let len = raw.len();
            raw.zeroize();
            return Err(PrintError::InvalidAccessCode(format!(
                "access code exceeds maximum length of {MAX_ACCESS_CODE_LEN} bytes (got {len})"
            )));
        }
        if !raw.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
            raw.zeroize();
            return Err(PrintError::InvalidAccessCode(
                "access code must contain only printable ASCII without whitespace or control characters"
                    .to_owned(),
            ));
        }
        Ok(Self(raw))
    }

    /// Parses and validates an access code from a string slice.
    pub fn parse(raw: &str) -> Result<Self, PrintError> {
        Self::new(raw.to_owned())
    }

    /// Exposes the secret access code strictly at the point of authentication.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// Returns `true` if the code matches Bambu Lab's 8-character ASCII alphanumeric LAN format.
    #[must_use]
    pub fn is_bambu_lan_format(&self) -> bool {
        self.0.len() == BAMBU_LAN_CODE_LEN && self.0.bytes().all(|b| b.is_ascii_alphanumeric())
    }
}

/// Validates a printer device serial used as a credential lookup key (`^[A-Za-z0-9_-]{1,64}$`).
fn validate_credential_serial(serial: &str) -> Result<(), PrintError> {
    if serial.is_empty() || serial.len() > MAX_SERIAL_LEN {
        return Err(PrintError::KeychainError(format!(
            "printer serial must be 1..={MAX_SERIAL_LEN} characters"
        )));
    }
    if !serial
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(PrintError::KeychainError(
            "printer serial must match ^[A-Za-z0-9_-]{1,64}$".to_owned(),
        ));
    }
    Ok(())
}

/// Thread-safe credential storage boundary for printer LAN Access Codes.
pub trait CredentialStore: Send + Sync {
    /// Stores or updates a printer's access code keyed by validated device serial.
    fn set_access_code(&self, serial: &str, code: &AccessCode) -> Result<(), PrintError>;

    /// Retrieves a printer's access code, or `Ok(None)` when absent.
    fn get_access_code(&self, serial: &str) -> Result<Option<AccessCode>, PrintError>;

    /// Deletes a printer's access code; missing entries succeed idempotently.
    fn delete_access_code(&self, serial: &str) -> Result<(), PrintError>;
}

/// Thread-safe in-memory credential store for deterministic tests and simulations.
#[derive(Default)]
pub struct InMemoryCredentialStore {
    entries: RwLock<HashMap<String, AccessCode>>,
}

impl fmt::Debug for InMemoryCredentialStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryCredentialStore")
            .finish_non_exhaustive()
    }
}

impl InMemoryCredentialStore {
    /// Creates an empty in-memory credential store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl CredentialStore for InMemoryCredentialStore {
    fn set_access_code(&self, serial: &str, code: &AccessCode) -> Result<(), PrintError> {
        validate_credential_serial(serial)?;
        let mut guard = self.entries.write().map_err(|_| {
            PrintError::KeychainError("in-memory credential store lock poisoned".to_owned())
        })?;
        guard.insert(serial.to_owned(), code.clone());
        Ok(())
    }

    fn get_access_code(&self, serial: &str) -> Result<Option<AccessCode>, PrintError> {
        validate_credential_serial(serial)?;
        let guard = self.entries.read().map_err(|_| {
            PrintError::KeychainError("in-memory credential store lock poisoned".to_owned())
        })?;
        Ok(guard.get(serial).cloned())
    }

    fn delete_access_code(&self, serial: &str) -> Result<(), PrintError> {
        validate_credential_serial(serial)?;
        let mut guard = self.entries.write().map_err(|_| {
            PrintError::KeychainError("in-memory credential store lock poisoned".to_owned())
        })?;
        let _ = guard.remove(serial);
        Ok(())
    }
}

/// macOS Keychain credential store backed by `Security.framework` with
/// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` and `kSecAttrSynchronizable = false`.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone)]
pub struct MacOsKeychainStore {
    service: String,
}

#[cfg(target_os = "macos")]
impl Default for MacOsKeychainStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "macos")]
impl MacOsKeychainStore {
    /// Creates a store targeting the default OwO Print Keychain service.
    #[must_use]
    pub fn new() -> Self {
        Self {
            service: DEFAULT_KEYCHAIN_SERVICE.to_owned(),
        }
    }

    /// Creates a store targeting a custom Keychain service (useful for isolated tests).
    #[must_use]
    pub fn with_service(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    /// Returns the configured Keychain service name.
    #[must_use]
    pub fn service(&self) -> &str {
        &self.service
    }

    fn account_for_serial(serial: &str) -> Result<String, PrintError> {
        validate_credential_serial(serial)?;
        Ok(format!("printer:{serial}"))
    }

    fn validate_service(&self) -> Result<(), PrintError> {
        if self.service.trim().is_empty() {
            return Err(PrintError::KeychainError(
                "keychain service name must not be empty".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod macos_keychain {
    use std::ptr;

    use core_foundation::base::{CFType, CFTypeRef, OSStatus, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::data::CFData;
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::string::{CFString, CFStringRef};
    use security_framework::base::Error as SecError;
    use security_framework_sys::access_control::kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
    use security_framework_sys::base::{errSecDuplicateItem, errSecItemNotFound, errSecSuccess};
    use security_framework_sys::item::{
        kSecAttrAccount, kSecAttrService, kSecAttrSynchronizable, kSecClass,
        kSecClassGenericPassword, kSecReturnData, kSecValueData,
    };
    use security_framework_sys::keychain_item::{
        SecItemAdd, SecItemCopyMatching, SecItemDelete, SecItemUpdate,
    };
    use zeroize::Zeroize;

    use super::{AccessCode, CredentialStore, MacOsKeychainStore};
    use crate::error::PrintError;

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        // Exported by Apple Security.framework (`SecItem.h`), omitted from `security-framework-sys`.
        static kSecAttrAccessible: CFStringRef;
    }

    /// Wraps a static Apple `Security.framework` `CFStringRef` constant under the Get Rule.
    fn wrap_static_key(key_ref: CFStringRef) -> CFString {
        // SAFETY: `key_ref` is an immutable global CFStringRef constant exported by
        // Security.framework for the lifetime of the process; `wrap_under_get_rule` retains it.
        unsafe { CFString::wrap_under_get_rule(key_ref) }
    }

    fn map_sec_status(op: &str, status: OSStatus) -> PrintError {
        let sec_err = SecError::from_code(status);
        PrintError::KeychainError(format!("{op} failed (OSStatus {status}): {sec_err}"))
    }

    fn base_query_pairs(service: &str, account: &str) -> Vec<(CFString, CFType)> {
        // SAFETY: Reading static CFStringRef symbols exported by Security.framework is valid
        // for the lifetime of the process.
        let (class_key, class_val, svc_key, acct_key, sync_key) = unsafe {
            (
                wrap_static_key(kSecClass),
                wrap_static_key(kSecClassGenericPassword).into_CFType(),
                wrap_static_key(kSecAttrService),
                wrap_static_key(kSecAttrAccount),
                wrap_static_key(kSecAttrSynchronizable),
            )
        };

        vec![
            (class_key, class_val),
            (svc_key, CFString::new(service).into_CFType()),
            (acct_key, CFString::new(account).into_CFType()),
            (sync_key, CFBoolean::false_value().into_CFType()),
        ]
    }

    impl CredentialStore for MacOsKeychainStore {
        fn set_access_code(&self, serial: &str, code: &AccessCode) -> Result<(), PrintError> {
            self.validate_service()?;
            let account = Self::account_for_serial(serial)?;

            // SAFETY: Reading static Security.framework CFStringRef constants is valid for the
            // lifetime of the process.
            let (accessible_key, accessible_val, value_data_key) = unsafe {
                (
                    wrap_static_key(kSecAttrAccessible),
                    wrap_static_key(kSecAttrAccessibleWhenUnlockedThisDeviceOnly).into_CFType(),
                    wrap_static_key(kSecValueData),
                )
            };

            let value_data = CFData::from_buffer(code.expose_secret().as_bytes()).into_CFType();

            let mut add_pairs = base_query_pairs(&self.service, &account);
            add_pairs.push((accessible_key.clone(), accessible_val.clone()));
            add_pairs.push((value_data_key.clone(), value_data.clone()));

            let add_dict = CFDictionary::from_CFType_pairs(&add_pairs);

            // SAFETY: `add_dict` is a valid immutable CFDictionaryRef for the duration of the call;
            // passing `null_mut()` requests no result reference.
            let status = unsafe { SecItemAdd(add_dict.as_concrete_TypeRef(), ptr::null_mut()) };

            if status == errSecSuccess {
                return Ok(());
            }

            if status == errSecDuplicateItem {
                let query_pairs = base_query_pairs(&self.service, &account);
                let query_dict = CFDictionary::from_CFType_pairs(&query_pairs);
                let update_dict = CFDictionary::from_CFType_pairs(&[
                    (accessible_key, accessible_val),
                    (value_data_key, value_data),
                ]);

                // SAFETY: Both `query_dict` and `update_dict` are valid immutable CFDictionaryRefs
                // for the duration of `SecItemUpdate`.
                let update_status = unsafe {
                    SecItemUpdate(
                        query_dict.as_concrete_TypeRef(),
                        update_dict.as_concrete_TypeRef(),
                    )
                };
                if update_status == errSecSuccess {
                    return Ok(());
                }
                return Err(map_sec_status("SecItemUpdate", update_status));
            }

            Err(map_sec_status("SecItemAdd", status))
        }

        fn get_access_code(&self, serial: &str) -> Result<Option<AccessCode>, PrintError> {
            self.validate_service()?;
            let account = Self::account_for_serial(serial)?;

            // SAFETY: Reading static Security.framework CFStringRef constant is valid for the
            // lifetime of the process.
            let return_data_key = unsafe { wrap_static_key(kSecReturnData) };

            let mut query_pairs = base_query_pairs(&self.service, &account);
            query_pairs.push((return_data_key, CFBoolean::true_value().into_CFType()));
            let query_dict = CFDictionary::from_CFType_pairs(&query_pairs);

            let mut result: CFTypeRef = ptr::null();
            // SAFETY: `query_dict` is a valid CFDictionaryRef and `&mut result` is a valid out-ptr.
            // On `errSecSuccess`, Security.framework transfers a +1 retained CFTypeRef under the
            // Create Rule.
            let status =
                unsafe { SecItemCopyMatching(query_dict.as_concrete_TypeRef(), &mut result) };

            if status == errSecItemNotFound {
                return Ok(None);
            }
            if status != errSecSuccess {
                return Err(map_sec_status("SecItemCopyMatching", status));
            }
            if result.is_null() {
                return Err(PrintError::KeychainError(
                    "SecItemCopyMatching succeeded with null result".to_owned(),
                ));
            }

            // SAFETY: `result` is non-null and owned under the Core Foundation Create Rule from
            // `SecItemCopyMatching`. Wrapping it transfers release responsibility to `CFType`.
            let cf_value = unsafe { CFType::wrap_under_create_rule(result) };
            let Some(cf_data) = cf_value.downcast_into::<CFData>() else {
                return Err(PrintError::KeychainError(
                    "SecItemCopyMatching returned unexpected non-CFData payload".to_owned(),
                ));
            };

            let bytes = cf_data.bytes().to_vec();
            let raw = match String::from_utf8(bytes) {
                Ok(s) => s,
                Err(err) => {
                    let mut invalid_bytes = err.into_bytes();
                    invalid_bytes.zeroize();
                    return Err(PrintError::InvalidAccessCode(
                        "keychain item is not valid UTF-8".to_owned(),
                    ));
                }
            };

            AccessCode::new(raw).map(Some)
        }

        fn delete_access_code(&self, serial: &str) -> Result<(), PrintError> {
            self.validate_service()?;
            let account = Self::account_for_serial(serial)?;

            let query_pairs = base_query_pairs(&self.service, &account);
            let query_dict = CFDictionary::from_CFType_pairs(&query_pairs);

            // SAFETY: `query_dict` is a valid immutable CFDictionaryRef for the call duration.
            let status = unsafe { SecItemDelete(query_dict.as_concrete_TypeRef()) };
            if status == errSecSuccess || status == errSecItemNotFound {
                Ok(())
            } else {
                Err(map_sec_status("SecItemDelete", status))
            }
        }
    }
}
