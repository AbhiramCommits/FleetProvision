//! Evidence from the TPM of this machine, through `tpm2-tools`.

use crate::replay::POLICY_PCRS;
use crate::tpm::measured;
use crate::types::{AttestationBlob, Distro, SecureBootState, TpmQuote};
use crate::AttestError;
use base64::Engine;
use rcgen::{CertificateParams, DnType, PublicKeyData, SignatureAlgorithm, SigningKey};
use std::path::{Path, PathBuf};
use std::process::Command;

const DEVICE: &str = "/dev/tpmrm0";
const EVENT_LOG: &str = "/sys/kernel/security/tpm0/binary_bios_measurements";

/// A signing key that exists only inside the TPM.
pub struct TpmKey {
    dir: PathBuf,
    public: Vec<u8>,
}

impl TpmKey {
    /// Create the key. `dir` holds the encrypted key context and scratch files.
    pub fn create(dir: &Path) -> Result<Self, AttestError> {
        if !Path::new(DEVICE).exists() {
            return Err(AttestError::Tpm(format!("{DEVICE} does not exist")));
        }
        std::fs::create_dir_all(dir)?;
        let mut key = Self {
            dir: dir.into(),
            public: vec![],
        };
        // The TPM derives the same key on every boot. `noda` keeps it usable after
        // power cuts, which a TPM counts as failed logins; the key has no password.
        key.run(
            "tpm2_createprimary -Q -C o -g sha256 -G ecc256:ecdsa-sha256:null -a fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|sign|noda -c ak.ctx -f pem -o ak.pem",
        )?;
        let der = pem::parse(std::fs::read(dir.join("ak.pem"))?)
            .map_err(|e| AttestError::Key(e.to_string()))?
            .into_contents();
        // The last 65 bytes of a P-256 public key file are the curve point.
        let start = der
            .len()
            .checked_sub(65)
            .ok_or_else(|| AttestError::Key("short public key".into()))?;
        key.public = der[start..].to_vec();
        Ok(key)
    }

    fn run(&self, command: &str) -> Result<(), AttestError> {
        let mut words = command.split(' ');
        let program = words.next().expect("a command is never empty");
        let output = Command::new(program)
            .args(words)
            .current_dir(&self.dir)
            .env("TPM2TOOLS_TCTI", format!("device:{DEVICE}"))
            .output()
            .map_err(|e| AttestError::Tpm(format!("{program}: {e}")))?;
        if output.status.success() {
            return Ok(());
        }
        Err(AttestError::Tpm(format!(
            "{program}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }

    pub fn csr_pem(&self) -> Result<String, AttestError> {
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params
            .distinguished_name
            .push(DnType::CommonName, "fleet-tpm-ak");
        Ok(params.serialize_request(self)?.pem()?)
    }

    /// Quote the policy PCRs over the nonce and collect the firmware log.
    pub fn evidence(
        &self,
        node_id: &str,
        site: &str,
        hostname: &str,
        distro: Distro,
        nonce: &str,
        ak_cert_pem: &str,
    ) -> Result<AttestationBlob, AttestError> {
        let pcrs = POLICY_PCRS.map(|p| p.to_string()).join(",");
        self.run(&format!(
            "tpm2_quote -c ak.ctx -l sha256:{pcrs} -q {nonce} -g sha256 -f plain -m quote.msg -s quote.sig"
        ))?;
        self.run(&format!("tpm2_pcrread sha256:{pcrs} -o pcrs.bin"))?;
        let b64 = |data: Vec<u8>| base64::engine::general_purpose::STANDARD.encode(data);
        let values = std::fs::read(self.dir.join("pcrs.bin"))?;
        let bios = |name: &str| {
            std::fs::read_to_string(format!("/sys/class/dmi/id/{name}")).unwrap_or_default()
        };
        measured(&AttestationBlob {
            version: 2,
            node_id: node_id.into(),
            site: site.into(),
            hostname: hostname.into(),
            distro,
            firmware: format!(
                "{} {}",
                bios("bios_vendor").trim(),
                bios("bios_version").trim()
            ),
            captured_at: fleet_pki::unix_now(),
            challenge: nonce.into(),
            secure_boot: SecureBootState {
                secure_boot: false,
                setup_mode: true,
                pk: vec![],
                kek: vec![],
                db: vec![],
                dbx: vec![],
            },
            quote: TpmQuote {
                pcr_selection: vec![],
                pcr_values: POLICY_PCRS
                    .iter()
                    .zip(values.chunks_exact(32))
                    .map(|(pcr, value)| (pcr.to_string(), hex::encode(value)))
                    .collect(),
                digest: String::new(),
                signature: b64(std::fs::read(self.dir.join("quote.sig"))?),
                nonce: String::new(),
                attest: Some(b64(std::fs::read(self.dir.join("quote.msg"))?)),
            },
            event_log: vec![],
            ak_cert_pem: ak_cert_pem.into(),
            raw_event_log: Some(b64(std::fs::read(EVENT_LOG)?)),
        })
    }
}

impl PublicKeyData for TpmKey {
    fn der_bytes(&self) -> &[u8] {
        &self.public
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl SigningKey for TpmKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let sign = || -> Result<Vec<u8>, AttestError> {
            std::fs::write(self.dir.join("csr.tbs"), message)?;
            // The key only signs data the TPM hashed itself. The ticket proves that.
            self.run("tpm2_hash -C o -g sha256 -t csr.ticket -o csr.digest csr.tbs")?;
            self.run(
                "tpm2_sign -c ak.ctx -g sha256 -s ecdsa -f plain -d -t csr.ticket -o csr.sig csr.digest",
            )?;
            Ok(std::fs::read(self.dir.join("csr.sig"))?)
        };
        sign().map_err(|error| {
            eprintln!("{error}");
            rcgen::Error::RemoteKeyError
        })
    }
}
