//! The datagram port (APP-159, plan D5): one transfer frame per datagram, never reordered,
//! merged, or split.

use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

/// Maximum accepted UDP datagram payload in octets (APP-159). Datagrams larger than this are
/// dropped rather than truncated or allocated at 64 KiB.
pub const MAX_DATAGRAM: usize = 4_096;

/// Maximum number of ignored datagrams (oversized or from an unexpected host) drained in one
/// [`UdpPort::recv`] call before returning `Ok(None)` so a flood cannot stall the caller.
const MAX_IGNORED_PER_RECV: usize = 64;

/// Where a datagram goes and comes from.
pub trait Port {
    /// Sends `octets` as one datagram.
    ///
    /// # Errors
    /// If the transport fails.
    fn send(&mut self, octets: &[u8]) -> io::Result<()>;

    /// The next datagram, waiting at most `wait`; `None` when none arrived in that time. A zero
    /// `wait` only looks.
    ///
    /// # Errors
    /// If the transport fails.
    fn recv(&mut self, wait: Duration) -> io::Result<Option<Vec<u8>>>;
}

/// A UDP socket with the address of the peer it sends to and a reusable receive buffer.
#[derive(Debug)]
pub struct UdpPort {
    socket: UdpSocket,
    peer: SocketAddr,
    allowed_peer: Option<IpAddr>,
    buf: Vec<u8>,
}

impl UdpPort {
    /// A port that receives on `socket` and sends to `peer`.
    ///
    /// Allocates one reusable receive buffer of [`MAX_DATAGRAM`] + 1 octets so oversized
    /// datagrams can be detected and dropped without truncating or allocating 64 KiB per call.
    /// By default, incoming datagrams are accepted only from `peer.ip()`; override with
    /// [`UdpPort::with_allowed_peer`].
    #[must_use]
    pub fn new(socket: UdpSocket, peer: SocketAddr) -> Self {
        Self {
            socket,
            peer,
            allowed_peer: Some(peer.ip()),
            buf: vec![0_u8; MAX_DATAGRAM + 1],
        }
    }

    /// Sets the allowed source IP for incoming datagrams (`None` accepts any host).
    #[must_use]
    pub const fn with_allowed_peer(mut self, peer_ip: Option<IpAddr>) -> Self {
        self.allowed_peer = peer_ip;
        self
    }

    fn accepts_sender(&self, addr: SocketAddr) -> bool {
        self.allowed_peer.is_none_or(|ip| addr.ip() == ip)
    }

    fn recv_nonblocking(&mut self) -> io::Result<Option<Vec<u8>>> {
        for _ in 0..MAX_IGNORED_PER_RECV {
            match self.socket.recv_from(&mut self.buf) {
                Ok((n, addr)) => {
                    if !self.accepts_sender(addr) || n > MAX_DATAGRAM {
                        continue;
                    }
                    return Ok(Some(self.buf[..n].to_vec()));
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }

    fn recv_blocking(&mut self, wait: Duration) -> io::Result<Option<Vec<u8>>> {
        self.socket.set_nonblocking(false)?;
        let deadline = Instant::now().checked_add(wait);
        for attempt in 0..MAX_IGNORED_PER_RECV {
            let timeout = match (attempt, deadline) {
                (_, None) => None,
                (0, Some(_)) => Some(wait),
                (_, Some(dl)) => {
                    let left = dl.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Ok(None);
                    }
                    Some(left)
                }
            };
            self.socket.set_read_timeout(timeout)?;
            match self.socket.recv_from(&mut self.buf) {
                Ok((n, addr)) => {
                    if !self.accepts_sender(addr) || n > MAX_DATAGRAM {
                        continue;
                    }
                    return Ok(Some(self.buf[..n].to_vec()));
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }
}

impl Port for UdpPort {
    fn send(&mut self, octets: &[u8]) -> io::Result<()> {
        let sent = self.socket.send_to(octets, self.peer)?;
        if sent == octets.len() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "datagram sent in part",
            ))
        }
    }

    fn recv(&mut self, wait: Duration) -> io::Result<Option<Vec<u8>>> {
        if wait.is_zero() {
            self.socket.set_nonblocking(true)?;
            let result = self.recv_nonblocking();
            let restore = self.socket.set_nonblocking(false);
            result.and_then(|v| restore.map(|()| v))
        } else {
            self.recv_blocking(wait)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::UdpSocket;
    use std::time::Duration;

    use super::{MAX_DATAGRAM, Port, UdpPort};

    #[test]
    fn one_frame_per_datagram_in_order() {
        // req: APP-159
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (aa, ba) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        let mut pa = UdpPort::new(a, ba);
        let mut pb = UdpPort::new(b, aa);
        assert_eq!(pb.recv(Duration::ZERO).unwrap(), None);
        let frames: [&[u8]; 3] = [&[1, 2, 3], &[4], &[5, 6]];
        for f in frames {
            pa.send(f).unwrap();
        }
        for f in frames {
            let got = pb.recv(Duration::from_secs(2)).unwrap().unwrap();
            assert_eq!(got, f, "no merge, no split, no reorder");
        }
        assert_eq!(pb.recv(Duration::from_millis(5)).unwrap(), None);
    }

    #[test]
    fn oversized_datagrams_are_dropped() {
        // req: APP-159
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (aa, ba) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        let mut pa = UdpPort::new(a, ba);
        let mut pb = UdpPort::new(b, aa);

        let oversized = vec![0xEE_u8; MAX_DATAGRAM + 1];
        pa.send(&oversized).unwrap();
        assert_eq!(pb.recv(Duration::from_millis(20)).unwrap(), None);

        // An oversized datagram followed by a valid one drops only the oversized one.
        pa.send(&oversized).unwrap();
        pa.send(&[0xAA, 0xBB, 0xCC]).unwrap();
        assert_eq!(
            pb.recv(Duration::from_secs(2)).unwrap().as_deref(),
            Some(&[0xAA, 0xBB, 0xCC][..])
        );
    }

    #[test]
    fn reuses_receive_buffer_across_datagrams() {
        // req: APP-159
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (aa, ba) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        let mut pa = UdpPort::new(a, ba);
        let mut pb = UdpPort::new(b, aa);

        let full = vec![0x5A_u8; MAX_DATAGRAM];
        pa.send(&full).unwrap();
        pa.send(&[1, 2]).unwrap();
        pa.send(&[9, 8, 7, 6]).unwrap();

        assert_eq!(pb.recv(Duration::from_secs(2)).unwrap(), Some(full));
        assert_eq!(
            pb.recv(Duration::from_secs(2)).unwrap().as_deref(),
            Some(&[1, 2][..])
        );
        assert_eq!(
            pb.recv(Duration::from_secs(2)).unwrap().as_deref(),
            Some(&[9, 8, 7, 6][..])
        );
    }

    #[test]
    fn recv_with_duration_max_does_not_panic() {
        // req: APP-159
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (aa, ba) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        let mut pa = UdpPort::new(a, ba);
        let mut pb = UdpPort::new(b, aa);
        pa.send(&[0xDE, 0xAD]).unwrap();
        assert_eq!(
            pb.recv(Duration::MAX).unwrap().as_deref(),
            Some(&[0xDE, 0xAD][..])
        );
    }
}
