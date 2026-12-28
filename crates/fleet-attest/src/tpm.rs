//! What a TPM and the firmware produce: the signed quote structure
//! (`TPMS_ATTEST`) and the binary TCG event log.

use crate::types::{AttestationBlob, SecureBootState, TcgEvent};
use crate::AttestError;
use base64::Engine;
use sha2::{Digest, Sha256};

const TPM_GENERATED: u32 = 0xff54_4347;
const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
const TPM_ALG_SHA256: u16 = 0x000b;
const EV_NO_ACTION: u32 = 0x3;
const EV_EFI_VARIABLE_DRIVER_CONFIG: u32 = 0x8000_0001;
/// EFI_CERT_SHA256_GUID as stored in a signature list.
const CERT_SHA256: [u8; 16] = [
    0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
];

/// Event type of the entry that gives PCR 0 its start value.
pub const STARTUP_LOCALITY: &str = "StartupLocality";

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], AttestError> {
        if len > self.0.len() {
            return Err(AttestError::Tpm("data ends too early".into()));
        }
        let (head, tail) = self.0.split_at(len);
        self.0 = tail;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], AttestError> {
        Ok(self.take(N)?.try_into().expect("length checked"))
    }
    fn be16(&mut self) -> Result<u16, AttestError> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    fn be32(&mut self) -> Result<u32, AttestError> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    fn le16(&mut self) -> Result<u16, AttestError> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    fn le32(&mut self) -> Result<u32, AttestError> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn le64(&mut self) -> Result<u64, AttestError> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn sized(&mut self) -> Result<&'a [u8], AttestError> {
        let len = self.be16()?;
        self.take(len.into())
    }
}

/// The parts of a `TPMS_ATTEST` quote the policy needs.
#[derive(Debug, PartialEq, Eq)]
pub struct Quoted {
    pub nonce: Vec<u8>,
    pub pcrs: Vec<u8>,
    pub digest: Vec<u8>,
}

pub fn parse_quote(attest: &[u8]) -> Result<Quoted, AttestError> {
    let mut r = Reader(attest);
    if r.be32()? != TPM_GENERATED || r.be16()? != TPM_ST_ATTEST_QUOTE {
        return Err(AttestError::Tpm("not a quote made by a TPM".into()));
    }
    r.sized()?; // name of the signing key
    let nonce = r.sized()?.to_vec();
    r.take(17 + 8)?; // clock and firmware version
    if r.be32()? != 1 || r.be16()? != TPM_ALG_SHA256 {
        return Err(AttestError::Tpm("expected one SHA-256 PCR bank".into()));
    }
    let len = r.array::<1>()?[0];
    let bitmap = r.take(len.into())?;
    let pcrs = (0..bitmap.len() * 8)
        .filter(|i| bitmap[i / 8] & (1 << (i % 8)) != 0)
        .map(|i| i as u8)
        .collect();
    let digest = r.sized()?.to_vec();
    if !r.0.is_empty() {
        return Err(AttestError::Tpm("extra bytes after the quote".into()));
    }
    Ok(Quoted {
        nonce,
        pcrs,
        digest,
    })
}

/// Read a crypto-agile TCG event log. The Secure Boot state comes from the
/// variables the firmware measured into PCR 7.
pub fn parse_event_log(raw: &[u8]) -> Result<(Vec<TcgEvent>, SecureBootState), AttestError> {
    let mut r = Reader(raw);
    // The first entry uses the old format and lists the hash algorithms.
    r.take(4 + 4 + 20)?;
    let len = r.le32()? as usize;
    let mut spec = Reader(r.take(len)?);
    if spec.take(16)? != b"Spec ID Event03\0" {
        return Err(AttestError::Tpm("not a TPM 2.0 event log".into()));
    }
    spec.take(8)?;
    let mut sizes = Vec::new();
    for _ in 0..spec.le32()? {
        sizes.push((spec.le16()?, spec.le16()? as usize));
    }

    let mut events = Vec::new();
    let mut state = SecureBootState {
        secure_boot: false,
        setup_mode: true,
        pk: vec![],
        kek: vec![],
        db: vec![],
        dbx: vec![],
    };
    while !r.0.is_empty() {
        let pcr = r.le32()?;
        let kind = r.le32()?;
        let mut sha256 = None;
        for _ in 0..r.le32()? {
            let algorithm = r.le16()?;
            let size = sizes
                .iter()
                .find(|(id, _)| *id == algorithm)
                .ok_or_else(|| AttestError::Tpm("unknown hash algorithm".into()))?
                .1;
            let digest = r.take(size)?;
            if algorithm == TPM_ALG_SHA256 {
                sha256 = Some(digest);
            }
        }
        let len = r.le32()? as usize;
        let data = r.take(len)?;
        if kind == EV_NO_ACTION {
            if let Some([locality]) = data.strip_prefix(b"StartupLocality\0") {
                events.push(TcgEvent {
                    pcr: 0,
                    digest: format!("{locality:064x}"),
                    event_type: STARTUP_LOCALITY.into(),
                    description: format!("locality {locality}"),
                });
            }
            continue;
        }
        let digest = sha256.ok_or_else(|| AttestError::Tpm("event without SHA-256".into()))?;
        let mut description = String::new();
        if kind == EV_EFI_VARIABLE_DRIVER_CONFIG {
            let (name, value) = variable(data)?;
            if pcr == 7 {
                if Sha256::digest(data)[..] != *digest {
                    return Err(AttestError::Tpm(format!("{name} does not match its hash")));
                }
                match name.as_str() {
                    "SecureBoot" => state.secure_boot = value == [1],
                    "PK" => {
                        state.pk = signatures(value)?;
                        state.setup_mode = state.pk.is_empty();
                    }
                    "KEK" => state.kek = signatures(value)?,
                    "db" => state.db = signatures(value)?,
                    "dbx" => state.dbx = signatures(value)?,
                    _ => {}
                }
            }
            description = name;
        }
        events.push(TcgEvent {
            pcr: u8::try_from(pcr).map_err(|_| AttestError::Tpm("bad PCR index".into()))?,
            digest: hex::encode(digest),
            event_type: format!("{kind:#x}"),
            description,
        });
    }
    Ok((events, state))
}

fn variable(data: &[u8]) -> Result<(String, &[u8]), AttestError> {
    let mut r = Reader(data);
    r.take(16)?;
    let name_len = r.le64()? as usize;
    let value_len = r.le64()? as usize;
    let name: Vec<u16> = r
        .take(name_len.saturating_mul(2))?
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Ok((String::from_utf16_lossy(&name), r.take(value_len)?))
}

/// Entries of an EFI signature database: hashes as they are, certificates as
/// their SHA-256.
fn signatures(value: &[u8]) -> Result<Vec<String>, AttestError> {
    let bad = || AttestError::Tpm("bad signature list".into());
    let mut out = Vec::new();
    let mut r = Reader(value);
    while !r.0.is_empty() {
        let kind = r.array::<16>()?;
        let list = r.le32()? as usize;
        let header = r.le32()? as usize;
        let size = r.le32()? as usize;
        let body = r.take(list.checked_sub(28).ok_or_else(bad)?)?;
        let body = body.get(header..).ok_or_else(bad)?;
        if size <= 16 {
            return Err(bad());
        }
        for entry in body.chunks_exact(size) {
            out.push(if kind == CERT_SHA256 {
                hex::encode(&entry[16..])
            } else {
                hex::encode(Sha256::digest(&entry[16..]))
            });
        }
    }
    Ok(out)
}

/// Replace everything a node says about itself with what its TPM quote and
/// firmware log say.
pub fn measured(blob: &AttestationBlob) -> Result<AttestationBlob, AttestError> {
    let decode = |field: &Option<String>, name: &str| {
        let text = field
            .as_ref()
            .ok_or_else(|| AttestError::Tpm(format!("{name} is missing")))?;
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .map_err(|e| AttestError::Tpm(format!("{name}: {e}")))
    };
    let quoted = parse_quote(&decode(&blob.quote.attest, "quote")?)?;
    let (events, secure_boot) = parse_event_log(&decode(&blob.raw_event_log, "event log")?)?;
    let mut out = blob.clone();
    out.quote.nonce = hex::encode(quoted.nonce);
    out.quote.pcr_selection = quoted.pcrs;
    out.quote.digest = hex::encode(quoted.digest);
    out.event_log = events;
    out.secure_boot = secure_boot;
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::fixtures::{generate_ak_keypair, issue_ak_cert, FIXTURE_NONCE};
    use crate::{compute_quote_digest, replay_event_log, Distro, Policy, TpmQuote, POLICY_PCRS};
    use fleet_pki::{Ca, CaConfig};
    use p256::ecdsa::{signature::Signer, Signature};

    fn b64(data: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(data)
    }

    fn var(name: &str, value: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 16];
        out.extend((name.len() as u64).to_le_bytes());
        out.extend((value.len() as u64).to_le_bytes());
        out.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
        out.extend(value);
        out
    }

    fn list(kind: [u8; 16], entry: &[u8]) -> Vec<u8> {
        let mut out = kind.to_vec();
        out.extend((28 + 16 + entry.len() as u32).to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend((16 + entry.len() as u32).to_le_bytes());
        out.extend([0u8; 16]);
        out.extend(entry);
        out
    }

    fn log(secure_boot: u8) -> Vec<u8> {
        let mut out = vec![0u8; 28];
        let mut spec = b"Spec ID Event03\0".to_vec();
        spec.extend([0u8; 8]);
        spec.extend(1u32.to_le_bytes());
        spec.extend(TPM_ALG_SHA256.to_le_bytes());
        spec.extend(32u16.to_le_bytes());
        spec.push(0);
        out.extend((spec.len() as u32).to_le_bytes());
        out.extend(spec);
        let mut add = |pcr: u32, kind: u32, data: &[u8]| {
            out.extend(pcr.to_le_bytes());
            out.extend(kind.to_le_bytes());
            out.extend(1u32.to_le_bytes());
            out.extend(TPM_ALG_SHA256.to_le_bytes());
            out.extend(Sha256::digest(data));
            out.extend((data.len() as u32).to_le_bytes());
            out.extend(data);
        };
        add(0, EV_NO_ACTION, b"StartupLocality\0\x03");
        add(0, 8, b"firmware");
        let config = EV_EFI_VARIABLE_DRIVER_CONFIG;
        add(7, config, &var("SecureBoot", &[secure_boot]));
        add(7, config, &var("PK", &list([1; 16], b"platform key")));
        add(7, config, &var("KEK", &list([1; 16], b"exchange key")));
        add(7, config, &var("dbx", &list(CERT_SHA256, &[0xab; 32])));
        add(4, 0x8000_0003, b"shim");
        out
    }

    /// Evidence shaped like a real TPM's, signed by a software key.
    pub(crate) fn evidence(secure_boot: u8) -> (AttestationBlob, String) {
        let raw = log(secure_boot);
        let (events, _) = parse_event_log(&raw).unwrap();
        let values: Vec<_> = replay_event_log(&events, &POLICY_PCRS)
            .unwrap()
            .into_iter()
            .collect();
        let mut attest = TPM_GENERATED.to_be_bytes().to_vec();
        attest.extend(TPM_ST_ATTEST_QUOTE.to_be_bytes());
        attest.extend([0, 2, 9, 9, 0, 32]);
        attest.extend(hex::decode(FIXTURE_NONCE).unwrap());
        attest.extend([0u8; 25]);
        attest.extend([0, 0, 0, 1, 0, 0x0b, 3, 0b1001_0101, 0b1000, 0, 0, 32]);
        attest.extend(Sha256::digest(
            values.iter().flat_map(|(_, v)| *v).collect::<Vec<_>>(),
        ));

        let mut ca = Ca::init_root(CaConfig::default()).unwrap();
        let (_, csr, key) = generate_ak_keypair().unwrap();
        let ak_cert_pem = issue_ak_cert(&mut ca, "n1", "dc1", &csr).unwrap();
        let signature: Signature = key.sign(&attest);
        let blob = AttestationBlob {
            version: 2,
            node_id: "n1".into(),
            site: "dc1".into(),
            hostname: "n1".into(),
            distro: Distro::Ubuntu,
            firmware: "test".into(),
            captured_at: 0,
            challenge: FIXTURE_NONCE.into(),
            // A lie: the measured state must win.
            secure_boot: SecureBootState {
                secure_boot: true,
                setup_mode: false,
                pk: vec!["aa".into()],
                kek: vec!["bb".into()],
                db: vec![],
                dbx: vec![],
            },
            quote: TpmQuote {
                pcr_selection: vec![],
                pcr_values: values
                    .iter()
                    .map(|(i, v)| (i.to_string(), hex::encode(v)))
                    .collect(),
                digest: String::new(),
                signature: b64(signature.to_der().as_bytes()),
                nonce: String::new(),
                attest: Some(b64(&attest)),
            },
            event_log: vec![],
            ak_cert_pem,
            raw_event_log: Some(b64(&raw)),
        };
        (blob, ca.trust_bundle_pem())
    }

    fn policy() -> Policy {
        Policy::from_yaml(include_str!("../../../policy/tpm.yaml")).unwrap()
    }

    #[test]
    fn an_approved_node_passes_and_an_unknown_one_does_not() {
        let (blob, ca) = evidence(1);
        let mut policy = policy();
        assert_eq!(
            policy.evaluate_with_ca(&blob, &ca).codes(),
            ["pcr_not_allowed"; 4]
        );
        policy.approve(&blob, &ca).unwrap();
        let verdict = policy.evaluate_with_ca(&blob, &ca);
        assert!(verdict.is_pass(), "{}", verdict.display_line());
    }

    #[test]
    fn secure_boot_state_comes_from_the_firmware_log() {
        let (blob, ca) = evidence(0);
        let mut policy = policy();
        assert!(policy
            .evaluate_with_ca(&blob, &ca)
            .codes()
            .contains(&"secure_boot_disabled"));
        assert!(policy.approve(&blob, &ca).is_err());
        assert_eq!(
            measured(&blob).unwrap().secure_boot.dbx,
            [hex::encode([0xab; 32])]
        );
    }

    #[test]
    fn changed_evidence_is_refused() {
        let (good, ca) = evidence(1);
        let mut policy = policy();
        policy.approve(&good, &ca).unwrap();
        let codes = |blob: &AttestationBlob| policy.evaluate_with_ca(blob, &ca).codes();

        let mut blob = good.clone();
        blob.challenge = "00".repeat(32);
        assert_eq!(codes(&blob), ["replayed_nonce"]);

        let mut blob = good.clone();
        blob.quote.pcr_values.insert("2".into(), "11".repeat(32));
        assert_eq!(
            codes(&blob),
            ["log_quote_mismatch", "quote_digest_mismatch"]
        );

        let mut blob = good.clone();
        let mut attest = base64::engine::general_purpose::STANDARD
            .decode(blob.quote.attest.unwrap())
            .unwrap();
        attest[50] ^= 1; // the clock, which only the signature covers
        blob.quote.attest = Some(b64(&attest));
        assert_eq!(codes(&blob), ["forged_quote"]);

        let mut blob = good;
        blob.raw_event_log = None;
        assert_eq!(codes(&blob), ["bad_event_log"]);
    }

    #[test]
    fn a_boot_of_the_virtual_rack_replays_to_its_signed_quote() {
        let sent: AttestationBlob =
            serde_json::from_str(include_str!("../../../fixtures/tpm/rack-node-1.json")).unwrap();
        let blob = measured(&sent).unwrap();
        for (pcr, value) in replay_event_log(&blob.event_log, &POLICY_PCRS).unwrap() {
            assert_eq!(blob.quote.pcr_values[&pcr.to_string()], hex::encode(value));
        }
        crate::quote::verify_quote_signature(&blob.ak_cert_pem, &blob.quote).unwrap();
        assert!(blob.secure_boot.secure_boot && !blob.secure_boot.setup_mode);
        assert_eq!(blob.secure_boot.dbx.len(), 372);
    }

    #[test]
    fn a_made_up_quote_is_refused_when_a_tpm_is_required() {
        let blob: AttestationBlob =
            serde_json::from_str(include_str!("../../../fixtures/ubuntu-good.json")).unwrap();
        assert!(policy().evaluate(&blob).codes().contains(&"no_tpm_quote"));
        assert!(compute_quote_digest(&blob.quote.pcr_selection, &blob.quote.pcr_values).is_ok());
    }
}
