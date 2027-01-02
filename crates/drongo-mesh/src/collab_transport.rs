//! Reusable post-quantum encrypted UDP session transport (`XQF2` 4-flight handshake ->
//! `XQF3` MAC-authenticated fragmented AEAD payload channel).
//!
//! Provides a single shared implementation of the 4-flight `HandshakePacketV4` negotiation
//! (with stateless `RetryCookie` and `AntiAmplificationGuard`) and replay-protected
//! `XQF3` + `Session` payload exchange for collaborative tools and Ring-2 bridges.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use interlinked_crypto::{AgilePeerKeypair, blake3_keyed};
use interlinked_mesh_auth::{
    AntiAmplificationGuard, EstablishedSession, HandshakePacketV4, InitiatorHandshake,
    ResponderHelloStep, RetryCookie, Session, responder_process_client_hello,
};

use crate::MeshError;
use crate::fragments::{
    FragReplayWindow, FragmentCookies, Reassembler, ReassemblyTier, derive_xqf3_directional_keys,
    parse_fragment, verify_authenticated_fragment,
};
use crate::transport::MeshUdpSocket;

const RESPONDER_START_MSG_ID: u64 = 100;
const INITIATOR_START_MSG_ID: u64 = 200;
const RETRY_RESEND_INTERVAL: Duration = Duration::from_millis(800);

/// Mutually authenticated post-quantum UDP session transport carrying replay-protected
/// `Session`-encrypted payloads over `XQF3` authenticated UDP fragments.
pub struct PqSessionTransport {
    socket: MeshUdpSocket,
    peer_addr: SocketAddr,
    session: Session,
    send_frag_key: [u8; 32],
    recv_frag_key: [u8; 32],
    reassembler: Reassembler,
    replay: FragReplayWindow,
    next_msg_id: u64,
    datagrams_sent: usize,
    established: EstablishedSession,
}

impl PqSessionTransport {
    /// Performs the 4-flight `XQF2` responder-side PQ handshake over `socket` and transitions
    /// into an established `XQF3`-authenticated [`PqSessionTransport`].
    pub fn handshake_responder_xqf2(
        socket: MeshUdpSocket,
        host_keys: &AgilePeerKeypair,
        cookie_key: &[u8; 32],
        cookies: FragmentCookies,
        timeout: Duration,
    ) -> Result<Self, MeshError> {
        let deadline = Instant::now() + timeout;
        let mut budget = AntiAmplificationGuard::new();
        let mut reasm = Reassembler::new();
        let resp_n1 = blake3_keyed(cookie_key, b"drongo-xqf2-resp-nonce-1");
        let resp_n2 = blake3_keyed(cookie_key, b"drongo-xqf2-resp-nonce-2");

        let (rx_hello1, peer_addr) = recv_xqf2_with_deadline(&socket, &mut reasm, deadline)?;
        let peer_ep = peer_addr.to_string().into_bytes();

        let ResponderHelloStep::SendRetry(retry_wire) = responder_process_client_hello(
            host_keys,
            cookie_key,
            &peer_ep,
            (20, 1),
            (&resp_n1, &resp_n2),
            &mut budget,
            &rx_hello1,
        )
        .map_err(|err| MeshError::SessionGuard(err.to_string()))?
        else {
            return Err(MeshError::MalformedFrame(
                "expected ServerRetry on initial ClientHello",
            ));
        };
        let d1 = socket.send_xqf2_packet(peer_addr, 2, cookies, &retry_wire)?;

        let (rx_hello2, _) = recv_xqf2_with_deadline(&socket, &mut reasm, deadline)?;
        let ResponderHelloStep::SendResponse {
            wire: resp_wire,
            pending,
        } = responder_process_client_hello(
            host_keys,
            cookie_key,
            &peer_ep,
            (20, 1),
            (&resp_n1, &resp_n2),
            &mut budget,
            &rx_hello2,
        )
        .map_err(|err| MeshError::SessionGuard(err.to_string()))?
        else {
            return Err(MeshError::MalformedFrame(
                "expected ServerResponse after valid RetryCookie",
            ));
        };
        let d2 = socket.send_xqf2_packet(peer_addr, 4, cookies, &resp_wire)?;

        let (rx_auth, _) = recv_xqf2_with_deadline(&socket, &mut reasm, deadline)?;
        let established = pending
            .finalize_client_auth(&rx_auth)
            .map_err(|err| MeshError::SessionGuard(err.to_string()))?;

        let now = Instant::now();
        let transcript = established.transcript_hash;
        let session = established.clone().into_live_session(now);
        let (h2s, s2h) = derive_xqf3_directional_keys(&transcript, session.session_id());

        Ok(Self {
            socket,
            peer_addr,
            session,
            send_frag_key: h2s,
            recv_frag_key: s2h,
            reassembler: Reassembler::new(),
            replay: FragReplayWindow::new(),
            next_msg_id: RESPONDER_START_MSG_ID,
            datagrams_sent: d1.saturating_add(d2),
            established,
        })
    }

    /// Performs the 4-flight `XQF2` initiator-side PQ handshake toward `host_addr` and
    /// transitions into an established `XQF3`-authenticated [`PqSessionTransport`].
    pub fn handshake_initiator_xqf2(
        socket: MeshUdpSocket,
        host_addr: SocketAddr,
        sender_keys: &AgilePeerKeypair,
        cookies: FragmentCookies,
        timeout: Duration,
    ) -> Result<Self, MeshError> {
        let deadline = Instant::now() + timeout;
        let init_id = sender_keys.identity().key_id;
        let init_nonce = blake3_keyed(&init_id, b"drongo-xqf2-init-nonce");
        let confirm_nonce = blake3_keyed(&init_id, b"drongo-xqf2-confirm-nonce");
        let initiator = InitiatorHandshake::new(sender_keys.clone(), init_nonce);
        let mut reasm = Reassembler::new();

        let (cookie, d1) = initiator_obtain_retry_cookie(
            &socket, host_addr, &initiator, cookies, &mut reasm, deadline,
        )?;
        let hello2 = initiator.build_client_hello(Some(cookie), 0);
        let d2 = socket.send_xqf2_packet(host_addr, 3, cookies, &hello2)?;

        let (rx_resp, _) = recv_xqf2_with_deadline(&socket, &mut reasm, deadline)?;
        let (auth_wire, established) = initiator
            .handle_server_response(&rx_resp, &confirm_nonce)
            .map_err(|err| MeshError::SessionGuard(err.to_string()))?;
        let d3 = socket.send_xqf2_packet(host_addr, 5, cookies, &auth_wire)?;

        let now = Instant::now();
        let transcript = established.transcript_hash;
        let session = established.clone().into_live_session(now);
        let (h2s, s2h) = derive_xqf3_directional_keys(&transcript, session.session_id());

        Ok(Self {
            socket,
            peer_addr: host_addr,
            session,
            send_frag_key: s2h,
            recv_frag_key: h2s,
            reassembler: Reassembler::new(),
            replay: FragReplayWindow::new(),
            next_msg_id: INITIATOR_START_MSG_ID,
            datagrams_sent: d1.saturating_add(d2).saturating_add(d3),
            established,
        })
    }

    /// Encrypts `plaintext` with [`Session::seal`], fragments it as `XQF3` MAC-authenticated
    /// UDP datagrams, transmits them to the peer, and returns the number of datagrams sent.
    pub fn send_authenticated_payload(&mut self, plaintext: &[u8]) -> Result<usize, MeshError> {
        let sealed = self
            .session
            .seal(plaintext, Instant::now())
            .map_err(|err| MeshError::SessionGuard(err.to_string()))?;
        let msg_id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.saturating_add(1);
        let sent =
            self.socket
                .send_xqf3_packet(self.peer_addr, msg_id, &self.send_frag_key, &sealed)?;
        self.datagrams_sent = self.datagrams_sent.saturating_add(sent);
        Ok(sent)
    }

    /// Receives and authenticates `XQF3` fragments (enforcing per-fragment MAC checks and
    /// [`FragReplayWindow`]), reassembles the packet, and decrypts it via [`Session::open`].
    pub fn recv_authenticated_payload(&mut self, timeout: Duration) -> Result<Vec<u8>, MeshError> {
        let deadline = Instant::now() + timeout;
        let epoch = self.session.rekey_epoch();
        let pkt = loop {
            let (dgram, src) = match self.socket.recv_from() {
                Ok(pair) => pair,
                Err(MeshError::Io(_)) if Instant::now() < deadline => continue,
                Err(err) => return Err(err),
            };
            let Some(parsed) = parse_fragment(&dgram) else {
                break dgram;
            };
            if !verify_authenticated_fragment(&dgram, &self.recv_frag_key) {
                return Err(MeshError::SessionDecryptionFailed);
            }
            if self.replay.is_replayed(parsed.message_id) {
                return Err(MeshError::SessionGuard(
                    "XQF3 message_id replayed".to_string(),
                ));
            }
            let msg_id = parsed.message_id;
            if let Some(reassembled) = self.reassembler.absorb_tiered_with_epoch(
                src,
                ReassemblyTier::Established,
                &dgram,
                epoch,
                Instant::now(),
            ) {
                self.replay.mark_completed(msg_id);
                break reassembled;
            }
        };

        self.session
            .open(&pkt, Instant::now())
            .map_err(|_| MeshError::SessionDecryptionFailed)
    }

    /// Returns the local UDP address of the underlying socket.
    pub fn local_addr(&self) -> Result<SocketAddr, MeshError> {
        self.socket.local_addr()
    }

    /// Returns the authenticated remote peer address.
    #[must_use]
    pub const fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Returns the cumulative number of UDP datagrams transmitted by this transport.
    #[must_use]
    pub const fn datagrams_sent(&self) -> usize {
        self.datagrams_sent
    }

    /// Returns the shared 32-byte handshake transcript session key committed by both peers.
    #[must_use]
    pub const fn session_key(&self) -> [u8; 32] {
        self.established.transcript_hash
    }

    /// Returns the 32-byte commitment identifying the authenticated remote peer key.
    #[must_use]
    pub fn peer_id(&self) -> [u8; 32] {
        self.established.peer_sign_pub.commitment()
    }

    /// Borrows the underlying negotiated [`EstablishedSession`].
    #[must_use]
    pub const fn established(&self) -> &EstablishedSession {
        &self.established
    }
}

fn recv_xqf2_with_deadline(
    socket: &MeshUdpSocket,
    reassembler: &mut Reassembler,
    deadline: Instant,
) -> Result<(Vec<u8>, SocketAddr), MeshError> {
    loop {
        let (dgram, src) = match socket.recv_from() {
            Ok(pair) => pair,
            Err(MeshError::Io(_)) if Instant::now() < deadline => continue,
            Err(err) => return Err(err),
        };
        if parse_fragment(&dgram).is_none() {
            return Ok((dgram, src));
        }
        if let Some(pkt) =
            reassembler.absorb_tiered(src, ReassemblyTier::Unauthenticated, &dgram, Instant::now())
        {
            return Ok((pkt, src));
        }
    }
}

fn initiator_obtain_retry_cookie(
    socket: &MeshUdpSocket,
    host_addr: SocketAddr,
    initiator: &InitiatorHandshake,
    cookies: FragmentCookies,
    reasm: &mut Reassembler,
    deadline: Instant,
) -> Result<(RetryCookie, usize), MeshError> {
    let hello1 = initiator.build_client_hello(None, 0);
    let mut msg_id = 1u64;
    let mut sent = 0usize;
    loop {
        sent = sent.saturating_add(socket.send_xqf2_packet(host_addr, msg_id, cookies, &hello1)?);
        msg_id = msg_id.saturating_add(10);
        let attempt_deadline = (Instant::now() + RETRY_RESEND_INTERVAL).min(deadline);
        match recv_xqf2_with_deadline(socket, reasm, attempt_deadline) {
            Ok((rx_retry, _)) => {
                let HandshakePacketV4::ServerRetry { cookie, .. } =
                    HandshakePacketV4::decode(&rx_retry)
                        .map_err(|err| MeshError::SessionGuard(err.to_string()))?
                else {
                    return Err(MeshError::MalformedFrame(
                        "expected decoded ServerRetry from responder",
                    ));
                };
                return Ok((cookie, sent));
            }
            Err(_) if Instant::now() < deadline => continue,
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::*;

    type TestResult = Result<(), MeshError>;

    #[test]
    fn loopback_xqf2_handshake_and_multifrag_xqf3_roundtrip() -> TestResult {
        let host_sock = MeshUdpSocket::bind_loopback()?;
        let host_addr = host_sock.local_addr()?;
        let sender_sock = MeshUdpSocket::bind_loopback()?;
        let host_keys = AgilePeerKeypair::from_seed(&[0x31; 32]);
        let sender_keys = AgilePeerKeypair::from_seed(&[0x42; 32]);
        let cookie_key = [0x53; 32];
        let cookies = FragmentCookies {
            echo: [0x64; 8],
            ret: [0x75; 8],
        };
        let timeout = Duration::from_secs(5);

        let host_keys_clone = host_keys.clone();
        let host_thread = thread::spawn(move || -> TestResult {
            let mut transport = PqSessionTransport::handshake_responder_xqf2(
                host_sock,
                &host_keys_clone,
                &cookie_key,
                cookies,
                timeout,
            )?;
            assert_eq!(
                transport.peer_id(),
                sender_keys.identity().sign_pub.commitment()
            );
            let received = transport.recv_authenticated_payload(timeout)?;
            assert_eq!(received.len(), 6_000);
            let sent = transport.send_authenticated_payload(&received)?;
            assert!(sent >= 5);
            assert!(transport.datagrams_sent() > sent);
            Ok(())
        });

        let mut initiator = PqSessionTransport::handshake_initiator_xqf2(
            sender_sock,
            host_addr,
            &AgilePeerKeypair::from_seed(&[0x42; 32]),
            cookies,
            timeout,
        )?;
        assert_eq!(initiator.peer_addr(), host_addr);
        assert_eq!(
            initiator.peer_id(),
            host_keys.identity().sign_pub.commitment()
        );
        assert_ne!(initiator.session_key(), [0u8; 32]);

        let payload: Vec<u8> = (0..6_000usize)
            .map(|i| ((i * 13 + 7) % 251) as u8)
            .collect();
        let sent_frags = initiator.send_authenticated_payload(&payload)?;
        assert!(sent_frags >= 5);
        let echoed = initiator.recv_authenticated_payload(timeout)?;
        assert_eq!(echoed, payload);

        host_thread
            .join()
            .map_err(|_| MeshError::Io("host thread panicked".to_string()))??;
        Ok(())
    }
}
