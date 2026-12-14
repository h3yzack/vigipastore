use crate::PairingError;
use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, PKCS_ED25519};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls13_signature, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    server::{
        danger::{ClientCertVerified, ClientCertVerifier},
        NoServerSessionStorage,
    },
    ClientConfig, DigitallySignedStruct, DistinguishedName, Error, ServerConfig, SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use x509_parser::{certificate::X509Certificate, prelude::FromDer, time::ASN1Time};
use zeroize::Zeroizing;

const MAX_CERTIFICATE: usize = 8192;
const ED25519_OID: &str = "1.3.101.112";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsMode {
    Pair,
    Reconnect,
}

impl TlsMode {
    pub(crate) fn protocol(self) -> &'static [u8] {
        match self {
            Self::Pair => b"vpg-pair/1",
            Self::Reconnect => b"vpg-sync/1",
        }
    }

    fn alpn(self) -> Vec<Vec<u8>> {
        vec![self.protocol().to_vec()]
    }
}

pub struct TlsIdentity {
    certificate: CertificateDer<'static>,
    private_key: Zeroizing<Vec<u8>>,
    spki: [u8; 32],
}

impl TlsIdentity {
    pub fn generate() -> Result<Self, PairingError> {
        let key = KeyPair::generate_for(&PKCS_ED25519).map_err(|_| PairingError::Entropy)?;
        let mut params =
            CertificateParams::new(Vec::<String>::new()).map_err(|_| PairingError::Transport)?;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let certificate = params
            .self_signed(&key)
            .map_err(|_| PairingError::Transport)?;
        Self::from_der(
            certificate.der().as_ref().to_vec(),
            Zeroizing::new(key.serialize_der()),
        )
    }

    // Callers must keep the private bytes in platform-protected storage.
    pub fn from_der(
        certificate: Vec<u8>,
        private_key: Zeroizing<Vec<u8>>,
    ) -> Result<Self, PairingError> {
        if private_key.len() > MAX_CERTIFICATE {
            return Err(PairingError::Invalid);
        }
        let certificate = CertificateDer::from(certificate);
        let spki =
            checked_spki(&certificate, UnixTime::now()).map_err(|_| PairingError::Invalid)?;
        let identity = Self {
            certificate,
            private_key,
            spki,
        };
        // Building a configuration also verifies that the key and certificate match.
        identity.server_config(TlsMode::Reconnect, vec![spki])?;
        Ok(identity)
    }

    pub fn spki(&self) -> [u8; 32] {
        self.spki
    }

    pub fn certificate_der(&self) -> &[u8] {
        self.certificate.as_ref()
    }

    pub fn private_key_der(&self) -> &[u8] {
        self.private_key.as_slice()
    }

    pub fn server_config(
        &self,
        mode: TlsMode,
        allowed_clients: Vec<[u8; 32]>,
    ) -> Result<ServerConfig, PairingError> {
        let provider = Arc::new(crypto_provider());
        let pins = match mode {
            TlsMode::Pair => None, // TLS identity is provisional until both users approve.
            TlsMode::Reconnect => Some(allowed_clients),
        };
        let verifier = Arc::new(PinnedVerifier {
            pins,
            algorithms: provider.signature_verification_algorithms,
        });
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| PairingError::Transport)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![self.certificate.clone()], self.key())
            .map_err(|_| PairingError::Transport)?;
        config.alpn_protocols = mode.alpn();
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        config.max_early_data_size = 0;
        Ok(config)
    }

    pub fn client_config(
        &self,
        mode: TlsMode,
        mac_pin: [u8; 32],
    ) -> Result<ClientConfig, PairingError> {
        let provider = Arc::new(crypto_provider());
        let verifier = Arc::new(PinnedVerifier {
            pins: Some(vec![mac_pin]),
            algorithms: provider.signature_verification_algorithms,
        });
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| PairingError::Transport)?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(vec![self.certificate.clone()], self.key())
            .map_err(|_| PairingError::Transport)?;
        config.alpn_protocols = mode.alpn();
        config.enable_early_data = false;
        config.resumption = rustls::client::Resumption::disabled();
        Ok(config)
    }

    fn key(&self) -> PrivateKeyDer<'static> {
        PrivatePkcs8KeyDer::from(self.private_key.to_vec()).into()
    }
}

// The v1 protocol uses the ring provider on both supported platforms.
#[allow(deprecated)]
fn crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn invalid_certificate() -> Error {
    Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure)
}

pub fn checked_spki(der: &[u8], now: UnixTime) -> Result<[u8; 32], Error> {
    if der.len() > MAX_CERTIFICATE {
        return Err(invalid_certificate());
    }
    let (extra, certificate) = X509Certificate::from_der(der).map_err(|_| invalid_certificate())?;
    let spki = certificate.public_key();
    let time = i64::try_from(now.as_secs())
        .ok()
        .and_then(|value| ASN1Time::from_timestamp(value).ok())
        .ok_or_else(invalid_certificate)?;
    let usage = certificate.key_usage().map_err(|_| invalid_certificate())?;
    let extended = certificate
        .extended_key_usage()
        .map_err(|_| invalid_certificate())?;
    if !extra.is_empty()
        || certificate.subject() != certificate.issuer()
        || !certificate.validity().is_valid_at(time)
        || spki.algorithm.algorithm.to_id_string() != ED25519_OID
        || certificate.signature_algorithm.algorithm.to_id_string() != ED25519_OID
        || spki.subject_public_key.data.len() != 32
        || !usage.is_some_and(|usage| usage.value.digital_signature())
        || !extended.is_some_and(|usage| usage.value.client_auth && usage.value.server_auth)
        || certificate.is_ca()
    {
        return Err(invalid_certificate());
    }
    certificate
        .verify_signature(None)
        .map_err(|_| invalid_certificate())?;
    Ok(Sha256::digest(spki.raw).into())
}

#[derive(Debug)]
struct PinnedVerifier {
    pins: Option<Vec<[u8; 32]>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl PinnedVerifier {
    fn verify_leaf(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), Error> {
        if !chain.is_empty() {
            return Err(invalid_certificate());
        }
        let pin = checked_spki(leaf.as_ref(), now)?;
        if self.pins.as_ref().is_some_and(|pins| !pins.contains(&pin)) {
            return Err(invalid_certificate());
        }
        Ok(())
    }
}

macro_rules! verify_signatures {
    () => {
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Err(invalid_certificate())
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            certificate: &CertificateDer<'_>,
            signature: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            verify_tls13_signature(message, certificate, signature, &self.algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }
    };
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.verify_leaf(leaf, chain, now)?;
        Ok(ServerCertVerified::assertion())
    }

    verify_signatures!();
}

impl ClientCertVerifier for PinnedVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.verify_leaf(leaf, chain, now)?;
        Ok(ClientCertVerified::assertion())
    }

    verify_signatures!();
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{ClientConnection, ServerConnection};

    fn handshake(
        mac: &TlsIdentity,
        phone: &TlsIdentity,
        pin: [u8; 32],
        server_mode: TlsMode,
        client_mode: TlsMode,
        allowed: Vec<[u8; 32]>,
    ) -> Result<([u8; 32], [u8; 32]), Error> {
        let mut mac =
            ServerConnection::new(Arc::new(mac.server_config(server_mode, allowed).unwrap()))?;
        let mut phone = ClientConnection::new(
            Arc::new(phone.client_config(client_mode, pin).unwrap()),
            "vigipastore.invalid".try_into().unwrap(),
        )?;
        for _ in 0..12 {
            let mut outgoing = Vec::new();
            while phone.wants_write() {
                phone.write_tls(&mut outgoing).unwrap();
            }
            if !outgoing.is_empty() {
                mac.read_tls(&mut outgoing.as_slice()).unwrap();
                mac.process_new_packets()?;
            }
            outgoing.clear();
            while mac.wants_write() {
                mac.write_tls(&mut outgoing).unwrap();
            }
            if !outgoing.is_empty() {
                phone.read_tls(&mut outgoing.as_slice()).unwrap();
                phone.process_new_packets()?;
            }
            if !phone.is_handshaking() && !mac.is_handshaking() {
                let label = b"EXPORTER-VigiPastore-Pair-v1";
                return Ok((
                    phone.export_keying_material([0; 32], label, Some(b""))?,
                    mac.export_keying_material([0; 32], label, Some(b""))?,
                ));
            }
        }
        Err(Error::General("handshake did not finish".into()))
    }

    #[test]
    fn tls_exporter_matches_and_reconnect_requires_both_pins() {
        let mac = TlsIdentity::generate().unwrap();
        let phone = TlsIdentity::generate().unwrap();
        let unknown = TlsIdentity::generate().unwrap();
        let (a, b) = handshake(
            &mac,
            &phone,
            mac.spki(),
            TlsMode::Pair,
            TlsMode::Pair,
            vec![],
        )
        .unwrap();
        assert_eq!(a, b);
        let (reconnected, _) = handshake(
            &mac,
            &phone,
            mac.spki(),
            TlsMode::Reconnect,
            TlsMode::Reconnect,
            vec![phone.spki()],
        )
        .unwrap();
        assert_ne!(reconnected, a);
        assert!(handshake(
            &mac,
            &unknown,
            mac.spki(),
            TlsMode::Reconnect,
            TlsMode::Reconnect,
            vec![phone.spki()]
        )
        .is_err());
        assert!(handshake(
            &mac,
            &phone,
            unknown.spki(),
            TlsMode::Pair,
            TlsMode::Pair,
            vec![]
        )
        .is_err());
        assert!(handshake(
            &mac,
            &phone,
            mac.spki(),
            TlsMode::Reconnect,
            TlsMode::Pair,
            vec![phone.spki()]
        )
        .is_err());
    }
}
