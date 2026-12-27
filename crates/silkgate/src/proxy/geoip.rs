//! Lock-free `ArcSwap` offline `.mmdb` ASN & Country lookup resolver with zero-downtime hot reload.

use std::fmt;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use arc_swap::ArcSwap;
use maxminddb::Reader;
use serde::Deserialize;
use tokio::sync::{Mutex as AsyncMutex, MutexGuard as AsyncMutexGuard};

use crate::config::GeoIpConfig;
use crate::core::asn::IpNetworkIdentity;

/// Minimum interval (in seconds) between background filesystem `stat` checks for `.mmdb` updates.
const MMDB_RELOAD_PROBE_INTERVAL_SECS: u64 = 15;

#[derive(Clone, PartialEq, Eq)]
struct DbFileFingerprint {
    path: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
}

struct GeoIpSnapshot {
    asn_reader: Option<Reader<Vec<u8>>>,
    asn_fingerprint: Option<DbFileFingerprint>,
    country_reader: Option<Reader<Vec<u8>>>,
    country_fingerprint: Option<DbFileFingerprint>,
}

#[derive(Deserialize)]
struct MmdbAsnRecord<'a> {
    autonomous_system_number: Option<u32>,
    autonomous_system_organization: Option<&'a str>,
    #[serde(borrow)]
    country: Option<MmdbCountrySubRecord<'a>>,
    country_code: Option<&'a str>,
}

#[derive(Deserialize)]
struct MmdbCountryRecord<'a> {
    #[serde(borrow)]
    country: Option<MmdbCountrySubRecord<'a>>,
    #[serde(borrow)]
    registered_country: Option<MmdbCountrySubRecord<'a>>,
    country_code: Option<&'a str>,
}

#[derive(Deserialize)]
struct MmdbCountrySubRecord<'a> {
    iso_code: Option<&'a str>,
}

/// Wait-free offline `.mmdb` IP-to-ASN and IP-to-Country resolver shared across listener tasks.
pub struct GeoIpResolver {
    snapshot: ArcSwap<GeoIpSnapshot>,
    last_probe_unix: AtomicU64,
    update_lock: AsyncMutex<()>,
}

impl fmt::Debug for GeoIpResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (asn_loaded, country_loaded) = self.status();
        f.debug_struct("GeoIpResolver")
            .field("asn_db_loaded", &asn_loaded)
            .field("country_db_loaded", &country_loaded)
            .finish_non_exhaustive()
    }
}

impl Default for GeoIpResolver {
    fn default() -> Self {
        Self::empty()
    }
}

impl GeoIpResolver {
    /// Creates an empty resolver with no loaded `.mmdb` databases.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            snapshot: ArcSwap::from_pointee(GeoIpSnapshot {
                asn_reader: None,
                asn_fingerprint: None,
                country_reader: None,
                country_fingerprint: None,
            }),
            last_probe_unix: AtomicU64::new(0),
            update_lock: AsyncMutex::new(()),
        }
    }

    /// Loads configured `.mmdb` files if present on disk, ignoring missing files gracefully.
    #[must_use]
    pub fn from_config(config: &GeoIpConfig) -> Self {
        let (asn_reader, asn_fingerprint) = load_optional_mmdb(&config.asn_db_file);
        let (country_reader, country_fingerprint) = load_optional_mmdb(&config.country_db_file);
        Self {
            snapshot: ArcSwap::from_pointee(GeoIpSnapshot {
                asn_reader,
                asn_fingerprint,
                country_reader,
                country_fingerprint,
            }),
            last_probe_unix: AtomicU64::new(0),
            update_lock: AsyncMutex::new(()),
        }
    }

    /// Constructs an in-memory resolver directly from raw `.mmdb` byte buffers.
    ///
    /// # Errors
    ///
    /// Returns an error string if either provided byte buffer is not a valid `MaxMind` DB v2 image.
    pub fn from_mmdb_bytes(
        asn_bytes: Option<Vec<u8>>,
        country_bytes: Option<Vec<u8>>,
    ) -> Result<Self, String> {
        let asn_reader = match asn_bytes {
            Some(bytes) => Some(Reader::from_source(bytes).map_err(|err| err.to_string())?),
            None => None,
        };
        let country_reader = match country_bytes {
            Some(bytes) => Some(Reader::from_source(bytes).map_err(|err| err.to_string())?),
            None => None,
        };
        Ok(Self {
            snapshot: ArcSwap::from_pointee(GeoIpSnapshot {
                asn_reader,
                asn_fingerprint: None,
                country_reader,
                country_fingerprint: None,
            }),
            // Disable disk polling for synthetic in-memory test instances.
            last_probe_unix: AtomicU64::new(u64::MAX),
            update_lock: AsyncMutex::new(()),
        })
    }

    /// Attempts to acquire the non-blocking single-flight `.mmdb` update lease (`None` when busy).
    pub fn try_lock_update(&self) -> Option<AsyncMutexGuard<'_, ()>> {
        self.update_lock.try_lock().ok()
    }

    /// Returns `(asn_db_loaded, country_db_loaded)` for Admin UI diagnostics.
    #[must_use]
    pub fn status(&self) -> (bool, bool) {
        let guard = self.snapshot.load();
        (guard.asn_reader.is_some(), guard.country_reader.is_some())
    }

    /// Forces an immediate check and atomic reload of `.mmdb` files from `config`.
    pub fn reload_if_changed(&self, config: &GeoIpConfig) {
        let current = self.snapshot.load();
        let next_asn_fp = stat_fingerprint(&config.asn_db_file);
        let next_country_fp = stat_fingerprint(&config.country_db_file);
        if next_asn_fp == current.asn_fingerprint && next_country_fp == current.country_fingerprint
        {
            return;
        }
        let (asn_reader, asn_fingerprint) = load_optional_mmdb(&config.asn_db_file);
        let (country_reader, country_fingerprint) = load_optional_mmdb(&config.country_db_file);
        self.snapshot.store(std::sync::Arc::new(GeoIpSnapshot {
            asn_reader,
            asn_fingerprint,
            country_reader,
            country_fingerprint,
        }));
    }

    /// Resolves ASN, organization, ISO country code, and cloud-datacenter classification in `< 1 us`.
    #[must_use]
    pub fn lookup(
        &self,
        client_ip: IpAddr,
        config: &GeoIpConfig,
        now_unix: u64,
    ) -> IpNetworkIdentity {
        let previous_probe = self.last_probe_unix.load(Ordering::Relaxed);
        if previous_probe != u64::MAX
            && now_unix.saturating_sub(previous_probe) >= MMDB_RELOAD_PROBE_INTERVAL_SECS
            && self
                .last_probe_unix
                .compare_exchange(
                    previous_probe,
                    now_unix,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
        {
            self.reload_if_changed(config);
        }

        let guard = self.snapshot.load();
        let mut asn: Option<u32> = None;
        let mut as_org: Option<&str> = None;
        let mut country: Option<&str> = None;

        if let Some(reader) = &guard.asn_reader
            && let Ok(lookup_result) = reader.lookup(client_ip)
            && let Ok(Some(record)) = lookup_result.decode::<MmdbAsnRecord<'_>>()
        {
            asn = record.autonomous_system_number;
            as_org = record.autonomous_system_organization;
            country = record
                .country
                .and_then(|sub| sub.iso_code)
                .or(record.country_code);
        }

        if let Some(reader) = &guard.country_reader
            && let Ok(lookup_result) = reader.lookup(client_ip)
            && let Ok(Some(record)) = lookup_result.decode::<MmdbCountryRecord<'_>>()
        {
            let resolved_country = record
                .country
                .and_then(|sub| sub.iso_code)
                .or_else(|| record.registered_country.and_then(|sub| sub.iso_code))
                .or(record.country_code);
            if resolved_country.is_some() {
                country = resolved_country;
            }
        }

        IpNetworkIdentity::from_raw(asn, as_org, country)
    }
}

fn stat_fingerprint(path: &Path) -> Option<DbFileFingerprint> {
    let metadata = fs::metadata(path).ok()?;
    if !metadata.is_file() {
        return None;
    }
    Some(DbFileFingerprint {
        path: path.to_path_buf(),
        len: metadata.len(),
        modified: metadata.modified().ok(),
    })
}

fn load_optional_mmdb(path: &Path) -> (Option<Reader<Vec<u8>>>, Option<DbFileFingerprint>) {
    let Some(fingerprint) = stat_fingerprint(path) else {
        return (None, None);
    };
    match Reader::open_readfile(path) {
        Ok(reader) => (Some(reader), Some(fingerprint)),
        Err(_) => (None, None),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn build_minimal_mmdb(asn: u32, org: &str, iso_country: &str) -> Vec<u8> {
        let push_string = |buffer: &mut Vec<u8>, value: &str| {
            let length = value.len();
            if length < 29 {
                buffer.push(0x40 | u8::try_from(length).unwrap_or(0));
            } else {
                buffer.push(0x40 | 0x1d);
                buffer.push(u8::try_from(length.saturating_sub(29)).unwrap_or(0));
            }
            buffer.extend_from_slice(value.as_bytes());
        };

        let mut record_data = Vec::new();
        record_data.push(0xe3);
        push_string(&mut record_data, "autonomous_system_number");
        let asn_bytes = asn.to_be_bytes();
        record_data.push(0xc4);
        record_data.extend_from_slice(&asn_bytes);
        push_string(&mut record_data, "autonomous_system_organization");
        push_string(&mut record_data, org);
        push_string(&mut record_data, "registered_country");
        record_data.push(0xe1);
        push_string(&mut record_data, "iso_code");
        push_string(&mut record_data, iso_country);

        let mut mmdb_image = Vec::new();
        mmdb_image.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x00, 0x11]);
        mmdb_image.extend_from_slice(&[0_u8; 16]);
        mmdb_image.extend_from_slice(&record_data);
        mmdb_image.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        mmdb_image.push(0xe9);
        push_string(&mut mmdb_image, "binary_format_major_version");
        mmdb_image.extend_from_slice(&[0xa1, 2]);
        push_string(&mut mmdb_image, "binary_format_minor_version");
        mmdb_image.push(0xa0);
        push_string(&mut mmdb_image, "build_epoch");
        mmdb_image.extend_from_slice(&[0x04, 2, 0x68, 0x00, 0x00, 0x00]);
        push_string(&mut mmdb_image, "database_type");
        push_string(&mut mmdb_image, "GeoLite2-ASN");
        push_string(&mut mmdb_image, "description");
        mmdb_image.push(0xe1);
        push_string(&mut mmdb_image, "en");
        push_string(&mut mmdb_image, "SilkGate Unit Test MMDB");
        push_string(&mut mmdb_image, "ip_version");
        mmdb_image.extend_from_slice(&[0xa1, 4]);
        push_string(&mut mmdb_image, "languages");
        mmdb_image.extend_from_slice(&[0x01, 4]);
        push_string(&mut mmdb_image, "en");
        push_string(&mut mmdb_image, "node_count");
        mmdb_image.extend_from_slice(&[0xc1, 1]);
        push_string(&mut mmdb_image, "record_size");
        mmdb_image.extend_from_slice(&[0xa1, 24]);
        mmdb_image
    }

    #[test]
    fn disk_mmdb_hot_reloads_on_change_and_skips_missing_or_corrupt_files() {
        let temp_dir = std::env::temp_dir().join(format!(
            "sg-geoip-unit-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        ));
        assert!(fs::create_dir_all(&temp_dir).is_ok());

        let geo_config = GeoIpConfig {
            asn_db_file: temp_dir.join("asn.mmdb"),
            country_db_file: temp_dir.join("country.mmdb"),
            ..GeoIpConfig::default()
        };

        // 1. Missing files start empty cleanly and format `Debug` cleanly:
        let resolver = GeoIpResolver::from_config(&geo_config);
        assert_eq!(resolver.status(), (false, false));
        assert!(format!("{resolver:?}").contains("GeoIpResolver"));
        assert_eq!(GeoIpResolver::default().status(), (false, false));

        // 2. Corrupt file on disk is ignored gracefully without panicking:
        assert!(fs::write(&geo_config.asn_db_file, b"not-a-valid-mmdb").is_ok());
        resolver.reload_if_changed(&geo_config);
        assert_eq!(resolver.status(), (false, false));
        assert!(GeoIpResolver::from_mmdb_bytes(Some(b"bad".to_vec()), None).is_err());

        // 3. Writing valid `.mmdb` files triggers automatic hot reload after the 15s probe window:
        assert!(
            fs::write(
                &geo_config.asn_db_file,
                build_minimal_mmdb(24_940, "Hetzner Online GmbH", "DE")
            )
            .is_ok()
        );
        assert!(
            fs::write(
                &geo_config.country_db_file,
                build_minimal_mmdb(24_940, "Hetzner Online GmbH", "DE")
            )
            .is_ok()
        );

        let sample_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50));
        let network_identity = resolver.lookup(sample_ip, &geo_config, 1_000);
        assert_eq!(resolver.status(), (true, true));
        assert_eq!(network_identity.asn, Some(24_940));
        assert_eq!(network_identity.country_code, "DE");
        assert!(network_identity.is_datacenter);

        // Unchanged fingerprint short-circuits `reload_if_changed` cleanly:
        resolver.reload_if_changed(&geo_config);
        assert_eq!(resolver.status(), (true, true));

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
