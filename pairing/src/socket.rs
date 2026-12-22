use crate::{
    exchange::ChannelBinding, transport::checked_spki, PairingError, TlsIdentity, TlsMode,
};
use rustls::{
    pki_types::{ServerName, UnixTime},
    server::Acceptor,
    ClientConnection, Connection, ServerConnection, StreamOwned,
};
use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    sync::Arc,
    time::{Duration, Instant},
};

const HANDSHAKE_LIMIT: Duration = Duration::from_secs(10);
const IO_LIMIT: Duration = Duration::from_secs(30);
const SESSION_LIMIT: Duration = Duration::from_secs(600);
const EXPORTER_LABEL: &[u8] = b"EXPORTER-VigiPastore-Pair-v1";

pub struct Channel {
    stream: TlsStream,
    mode: TlsMode,
    peer_spki: [u8; 32],
    notification_finished: bool,
}

impl Channel {
    pub fn connect(
        endpoint: SocketAddr,
        mode: TlsMode,
        identity: &TlsIdentity,
        pin: [u8; 32],
    ) -> Result<Self, PairingError> {
        let started = Instant::now();
        let stream = TcpStream::connect_timeout(&endpoint, HANDSHAKE_LIMIT).map_err(transport)?;
        let connection = ClientConnection::new(
            Arc::new(identity.client_config(mode, pin)?),
            ServerName::IpAddress(endpoint.ip().into()),
        )
        .map_err(transport)?;
        Self::finish(
            Connection::Client(connection),
            TimedStream::new(stream, started),
            mode,
        )
    }

    pub fn accept(
        stream: TcpStream,
        identity: &TlsIdentity,
        invite_open: bool,
        allowed_peers: Vec<[u8; 32]>,
    ) -> Result<Self, PairingError> {
        // BSD can inherit nonblocking mode from the listener. TLS reads use
        // socket timeouts and must wait for packets on this connection.
        stream.set_nonblocking(false).map_err(transport)?;
        let mut stream = TimedStream::new(stream, Instant::now());
        let mut acceptor = Acceptor::default();
        let accepted = loop {
            if acceptor.read_tls(&mut stream).map_err(transport)? == 0 {
                return Err(PairingError::Transport);
            }
            if let Some(accepted) = acceptor.accept().map_err(transport)? {
                break accepted;
            }
        };
        // Require one protocol so a client cannot fall through from reconnect
        // into provisional admission by offering both ALPNs.
        let mode = {
            let hello = accepted.client_hello();
            let mut advertised = hello.alpn().ok_or(PairingError::Unauthorized)?;
            match (advertised.next(), advertised.next()) {
                (Some(protocol), None) if invite_open && protocol == TlsMode::Pair.protocol() => {
                    TlsMode::Pair
                }
                (Some(protocol), None)
                    if !allowed_peers.is_empty() && protocol == TlsMode::Reconnect.protocol() =>
                {
                    TlsMode::Reconnect
                }
                _ => return Err(PairingError::Unauthorized),
            }
        };
        let config = identity.server_config(mode, allowed_peers)?;
        let connection = accepted
            .into_connection(Arc::new(config))
            .map_err(transport)?;
        Self::finish(Connection::Server(connection), stream, mode)
    }

    fn finish(
        mut connection: Connection,
        mut stream: TimedStream,
        mode: TlsMode,
    ) -> Result<Self, PairingError> {
        while connection.is_handshaking() {
            connection.complete_io(&mut stream).map_err(transport)?;
        }
        if connection.alpn_protocol() != Some(mode.protocol()) {
            return Err(PairingError::Unauthorized);
        }
        let cert = connection
            .peer_certificates()
            .and_then(|certs| certs.first())
            .ok_or(PairingError::Unauthorized)?;
        let peer_spki = checked_spki(cert, UnixTime::now()).map_err(transport)?;
        stream.deadline = stream.started + SESSION_LIMIT;
        stream.io_limit = IO_LIMIT;
        Ok(Self {
            stream: match connection {
                Connection::Client(conn) => TlsStream::Client(StreamOwned::new(conn, stream)),
                Connection::Server(conn) => TlsStream::Server(StreamOwned::new(conn, stream)),
            },
            mode,
            peer_spki,
            notification_finished: false,
        })
    }

    pub fn mode(&self) -> TlsMode {
        self.mode
    }

    pub fn peer_spki(&self) -> [u8; 32] {
        self.peer_spki
    }

    pub(crate) fn pairing_binding(&self) -> Result<ChannelBinding, PairingError> {
        if self.mode != TlsMode::Pair {
            return Err(PairingError::Unauthorized);
        }
        let exporter = match &self.stream {
            TlsStream::Client(stream) => {
                stream
                    .conn
                    .export_keying_material([0; 32], EXPORTER_LABEL, Some(b""))
            }
            TlsStream::Server(stream) => {
                stream
                    .conn
                    .export_keying_material([0; 32], EXPORTER_LABEL, Some(b""))
            }
        }
        .map_err(transport)?;
        Ok(ChannelBinding {
            peer_spki: self.peer_spki,
            exporter,
        })
    }

    pub(crate) fn require_open(&mut self) -> Result<(), PairingError> {
        let (plaintext, tcp) = match &mut self.stream {
            TlsStream::Client(stream) => (stream.conn.reader(), &stream.sock.stream),
            TlsStream::Server(stream) => (stream.conn.reader(), &stream.sock.stream),
        };
        let mut plaintext = plaintext;
        let mut byte = [0];
        // A close_notify, EOF, or unexpected pipelined message invalidates an
        // uncommitted attempt. A silent network failure may surface later.
        if !plaintext
            .read(&mut byte)
            .is_err_and(|err| err.kind() == io::ErrorKind::WouldBlock)
        {
            return Err(PairingError::Transport);
        }
        tcp.set_nonblocking(true).map_err(transport)?;
        let open = tcp
            .peek(&mut byte)
            .is_err_and(|err| err.kind() == io::ErrorKind::WouldBlock);
        tcp.set_nonblocking(false).map_err(transport)?;
        if !open {
            return Err(PairingError::Transport);
        }
        Ok(())
    }

    pub fn cancellation_handle(&self) -> Result<TcpStream, PairingError> {
        let timed = match &self.stream {
            TlsStream::Client(stream) => &stream.sock,
            TlsStream::Server(stream) => &stream.sock,
        };
        timed.stream.try_clone().map_err(transport)
    }

    pub(crate) fn finish_removal_notification(&mut self) {
        self.notification_finished = true;
        if let Ok(socket) = self.cancellation_handle() {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }
}

enum TlsStream {
    Client(StreamOwned<ClientConnection, TimedStream>),
    Server(StreamOwned<ServerConnection, TimedStream>),
}

impl Read for Channel {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.notification_finished {
            return Err(io::ErrorKind::NotConnected.into());
        }
        match &mut self.stream {
            TlsStream::Client(stream) => stream.read(buffer),
            TlsStream::Server(stream) => stream.read(buffer),
        }
    }
}

impl Write for Channel {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if self.notification_finished {
            return Err(io::ErrorKind::NotConnected.into());
        }
        match &mut self.stream {
            TlsStream::Client(stream) => stream.write(buffer),
            TlsStream::Server(stream) => stream.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.notification_finished {
            return Err(io::ErrorKind::NotConnected.into());
        }
        match &mut self.stream {
            TlsStream::Client(stream) => stream.flush(),
            TlsStream::Server(stream) => stream.flush(),
        }
    }
}

struct TimedStream {
    stream: TcpStream,
    started: Instant,
    deadline: Instant,
    io_limit: Duration,
}

impl TimedStream {
    fn new(stream: TcpStream, started: Instant) -> Self {
        Self {
            stream,
            started,
            deadline: started + HANDSHAKE_LIMIT,
            io_limit: HANDSHAKE_LIMIT,
        }
    }

    fn timeout(&self) -> io::Result<Duration> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(self.io_limit.min(remaining))
    }
}

impl Read for TimedStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.timeout()?))?;
        self.stream.read(buffer)
    }
}

impl Write for TimedStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.timeout()?))?;
        self.stream.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn transport<T>(_: T) -> PairingError {
    PairingError::Transport
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, sync::mpsc, thread};

    #[test]
    fn old_pairing_and_reconnect_protocols_are_rejected_at_admission() {
        for (mode, old) in [
            (TlsMode::Pair, b"vpg-pair/1".as_slice()),
            (TlsMode::Reconnect, b"vpg-sync/1".as_slice()),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint = listener.local_addr().unwrap();
            let mac = TlsIdentity::generate().unwrap();
            let pin = mac.spki();
            let phone = TlsIdentity::generate().unwrap();
            let phone_pin = phone.spki();
            let server = thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                Channel::accept(stream, &mac, true, vec![phone_pin]).map(|_| ())
            });
            let mut config = phone.client_config(mode, pin).unwrap();
            config.alpn_protocols = vec![old.to_vec()];
            let mut client = ClientConnection::new(
                Arc::new(config),
                ServerName::IpAddress(endpoint.ip().into()),
            )
            .unwrap();
            client
                .write_tls(&mut TcpStream::connect(endpoint).unwrap())
                .unwrap();
            assert_eq!(server.join().unwrap(), Err(PairingError::Unauthorized));
        }
    }

    #[test]
    fn accepted_nonblocking_socket_waits_for_delayed_client_hello() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let mac = TlsIdentity::generate().unwrap();
        let pin = mac.spki();
        let phone = TlsIdentity::generate().unwrap();
        let (accepted, ready) = mpsc::channel();

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            // BSD listeners can pass this flag to accepted connections.
            stream.set_nonblocking(true).unwrap();
            accepted.send(()).unwrap();
            Channel::accept(stream, &mac, true, vec![]).map(|channel| channel.peer_spki())
        });
        let tcp = TcpStream::connect(endpoint).unwrap();
        ready.recv().unwrap();
        thread::sleep(Duration::from_millis(50));
        let client = ClientConnection::new(
            Arc::new(phone.client_config(TlsMode::Pair, pin).unwrap()),
            ServerName::IpAddress(endpoint.ip().into()),
        )
        .unwrap();
        let result = Channel::finish(
            Connection::Client(client),
            TimedStream::new(tcp, Instant::now()),
            TlsMode::Pair,
        );
        assert_eq!(server.join().unwrap(), Ok(phone.spki()));
        assert_eq!(
            result.unwrap_or_else(|error| panic!("{error}")).peer_spki(),
            pin
        );
    }
}
