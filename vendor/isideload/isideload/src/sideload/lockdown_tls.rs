//! Lockdown TLS for a device whose public key was recorded during pairing.
use std::{sync::Arc, time::Duration};

use idevice::{Idevice, IdeviceError, pairing_file::PairingFile, services::lockdown::LockdownClient};
use plist::{Dictionary, Value};
use rootcause::prelude::*;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{WebPkiSupportedAlgorithms, ring, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
};
use tokio_rustls::TlsConnector;
use x509_cert::{
    Certificate,
    der::{Decode, Encode},
};

use crate::SideloadError;

const MAX_LOCKDOWN_REPLY: usize = 64 * 1024;

fn public_key(certificate: &CertificateDer<'_>) -> Result<Vec<u8>, Error> {
    Certificate::from_der(certificate)
        .and_then(|parsed| parsed.tbs_certificate.subject_public_key_info.to_der())
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))
}

#[derive(Debug)]
struct PairedDeviceKey {
    public_key: Vec<u8>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PairedDeviceKey {
    fn verify_server_cert(
        &self,
        presented: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // Lockdown may issue another certificate for the same device key.
        if public_key(presented)? != self.public_key {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, certificate, signature, &self.algorithms)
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
        self.algorithms.supported_schemes()
    }
}

fn connection_config(pairing: &PairingFile) -> Result<ClientConfig, Report> {
    let provider = Arc::new(ring::default_provider());
    let verifier = PairedDeviceKey {
        public_key: public_key(&pairing.device_certificate)?,
        algorithms: provider.signature_verification_algorithms,
    };
    let private_key = PrivateKeyDer::from_pem_slice(&pairing.host_private_key)
        .map_err(|_| report!("Invalid paired host key"))?;
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(vec![pairing.host_certificate.clone()], private_key)?)
}

fn requires_tls(reply: &Dictionary) -> bool {
    !reply.contains_key("Error") && reply.get("EnableSessionSSL") == Some(&Value::Boolean(true))
}

fn start_session_rejection(reply: &Dictionary) -> Option<IdeviceError> {
    match reply.get("Error").and_then(Value::as_string) {
        Some("InvalidHostID") => Some(IdeviceError::InvalidHostID),
        Some("PasswordProtected") => Some(IdeviceError::PasswordProtected),
        Some("DeviceLocked") => Some(IdeviceError::DeviceLocked),
        Some("UserDeniedPairing") => Some(IdeviceError::UserDeniedPairing),
        _ => None,
    }
}

/// Start a fresh Lockdown session that requires proof of the paired key.
pub async fn start_pinned_lockdown_session(
    mut connection: Idevice,
    pairing: &PairingFile,
) -> Result<LockdownClient, Report> {
    tokio::time::timeout(Duration::from_secs(10), async {
        let request = Dictionary::from_iter([
            ("Label", Value::String("WatchBridge".into())),
            ("Request", Value::String("StartSession".into())),
            ("HostID", Value::String(pairing.host_id.clone())),
            ("SystemBUID", Value::String(pairing.system_buid.clone())),
        ]);
        let mut payload = Vec::new();
        plist::to_writer_xml(&mut payload, &request)?;
        let length = u32::try_from(payload.len())?.to_be_bytes();
        connection.send_raw(&length).await.map_err(SideloadError::IdeviceError)?;
        connection.send_raw(&payload).await.map_err(SideloadError::IdeviceError)?;
        let prefix = connection.read_raw(4).await.map_err(SideloadError::IdeviceError)?;
        let size = u32::from_be_bytes(
            prefix.try_into().map_err(|_| report!("Invalid Lockdown frame"))?,
        ) as usize;
        if !(1..=MAX_LOCKDOWN_REPLY).contains(&size) {
            bail!("Device Lockdown session reply exceeds bounds");
        }
        let reply = connection.read_raw(size).await.map_err(SideloadError::IdeviceError)?;
        let reply: Dictionary =
            plist::from_bytes(&reply).map_err(|_| report!("Invalid Device Lockdown reply"))?;
        if let Some(rejection) = start_session_rejection(&reply) {
            return Err(SideloadError::IdeviceError(rejection).into());
        }
        if !requires_tls(&reply) {
            bail!("Device Lockdown did not agree to an encrypted session");
        }
        secure_paired_socket(connection, pairing).await.map(LockdownClient::new)
    })
    .await
    .map_err(|_| SideloadError::IdeviceError(idevice::IdeviceError::Timeout))?
}

/// Upgrade a service socket that already requested TLS, using the saved device key.
pub(super) async fn secure_paired_socket(
    connection: Idevice,
    pairing: &PairingFile,
) -> Result<Idevice, Report> {
    let config = connection_config(pairing)?;
    let socket = connection
        .get_socket()
        .ok_or_else(|| report!("Missing paired device socket"))?;
    let tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("Device")?, socket)
        .await?;
    Ok(Idevice::new(Box::new(tls), "WatchBridge"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair};

    #[test]
    fn paired_key_verifier_accepts_only_the_recorded_public_key() {
        let key = KeyPair::generate().unwrap();
        let first = CertificateParams::new(vec!["first.example.invalid".into()])
            .unwrap().self_signed(&key).unwrap();
        let reissued = CertificateParams::new(vec!["second.example.invalid".into()])
            .unwrap().self_signed(&key).unwrap();
        let stranger = rcgen::generate_simple_self_signed(vec!["first.example.invalid".into()]).unwrap();
        let verifier = PairedDeviceKey {
            public_key: public_key(first.der()).unwrap(),
            algorithms: ring::default_provider().signature_verification_algorithms,
        };
        let name = ServerName::try_from("Device").unwrap();
        let time = UnixTime::since_unix_epoch(std::time::Duration::from_secs(0));
        assert!(verifier.verify_server_cert(reissued.der(), &[], &name, &[], time).is_ok());
        assert!(verifier.verify_server_cert(stranger.cert.der(), &[], &name, &[], time).is_err());
    }

    #[tokio::test]
    async fn session_negotiates_tls_with_the_recorded_watch_key() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let watch = rcgen::generate_simple_self_signed(vec!["Device".into()]).unwrap();
        let stranger = rcgen::generate_simple_self_signed(vec!["Device".into()]).unwrap();
        let host = rcgen::generate_simple_self_signed(vec!["Host".into()]).unwrap();
        let pairing = PairingFile {
            device_certificate: watch.cert.der().clone(),
            host_certificate: host.cert.der().clone(),
            host_private_key: host.signing_key.serialize_pem().into_bytes(),
            root_certificate: host.cert.der().clone(),
            root_private_key: Vec::new(),
            host_id: "synthetic-host".into(),
            system_buid: "synthetic-system".into(),
            escrow_bag: None,
            wifi_mac_address: String::new(),
            udid: Some("synthetic-watch".into()),
        };
        for (peer, accepted) in [(&watch, true), (&stranger, false)] {
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions().unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![peer.cert.der().clone()], peer.signing_key.serialize_der().try_into().unwrap())
                .unwrap();
            let (local, mut remote) = tokio::io::duplex(MAX_LOCKDOWN_REPLY);
            let server = async {
                let length = remote.read_u32().await.unwrap() as usize;
                let mut request = vec![0; length];
                remote.read_exact(&mut request).await.unwrap();
                let request: Dictionary = plist::from_bytes(&request).unwrap();
                assert_eq!(request["Request"].as_string(), Some("StartSession"));
                let mut reply = Vec::new();
                plist::to_writer_xml(
                    &mut reply,
                    &Dictionary::from_iter([("EnableSessionSSL", Value::Boolean(true))]),
                ).unwrap();
                remote.write_u32(reply.len() as u32).await.unwrap();
                remote.write_all(&reply).await.unwrap();
                tokio_rustls::TlsAcceptor::from(Arc::new(config)).accept(remote).await
            };
            let (client, peer) = tokio::join!(
                start_pinned_lockdown_session(Idevice::new(Box::new(local), "test"), &pairing),
                server
            );
            assert_eq!(client.is_ok(), accepted);
            if accepted {
                assert!(peer.is_ok());
            }
        }
    }

    #[test]
    fn session_review_preserves_known_lockdown_rejections() {
        let reply = |error: &str| Dictionary::from_iter([("Error", Value::String(error.into()))]);
        assert!(matches!(start_session_rejection(&reply("InvalidHostID")), Some(IdeviceError::InvalidHostID)));
        assert!(matches!(start_session_rejection(&reply("PasswordProtected")), Some(IdeviceError::PasswordProtected)));
        assert!(start_session_rejection(&reply("unexpected-device-error")).is_none());
    }

    #[test]
    fn plaintext_or_rejected_session_cannot_continue() {
        let mut reply = Dictionary::new();
        assert!(!requires_tls(&reply));
        reply.insert("EnableSessionSSL".into(), Value::Boolean(false));
        assert!(!requires_tls(&reply));
        reply.insert("EnableSessionSSL".into(), Value::Boolean(true));
        assert!(requires_tls(&reply));
        reply.insert("Error".into(), Value::String("Rejected".into()));
        assert!(!requires_tls(&reply));
    }
}
