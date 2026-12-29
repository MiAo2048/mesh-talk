//! Network-local alternatives never supply a LAN endpoint. Each operation
//! captures a revocable binding, separate from the account policy guard.
use super::{
    Arc, Channel, ConversationId, Node, NodeError, OverlaySync, PublicIdentity, Purpose, TcpStream,
    TransportError, io, route_timing, timeout, transport,
};
use crate::node::session_pool::{AuthenticationAdmission, remote_dial_timed_out};
use std::{
    net::SocketAddr,
    sync::{Mutex, Weak},
    time::Duration,
};
use tokio::sync::{oneshot, watch};

#[cfg(any(test, feature = "embedded-tailscale"))]
pub(crate) mod tailscale;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageRoute {
    Direct,
    Embedded,
}

#[derive(Default)]
pub(in crate::node) struct Directory(Mutex<Weak<Bindings>>);

#[derive(Default)]
struct Bindings(Mutex<Vec<Binding>>);

type Dial = Arc<dyn Fn() -> io::Result<oneshot::Receiver<io::Result<TcpStream>>> + Send + Sync>;

struct Binding {
    revision: u64,
    device: PublicIdentity,
    account: String,
    dial: Dial,
    lifetime: watch::Sender<()>,
    #[cfg(any(test, feature = "embedded-tailscale"))]
    peer: String,
}

pub(in crate::node) struct Lease {
    binding: Dial,
    revoked: watch::Receiver<()>,
}

impl Directory {
    fn lookup<T>(&self, f: impl FnOnce(&[Binding]) -> T) -> T {
        let Some(bindings) = self.0.lock().expect("overlay").upgrade() else {
            return f(&[]);
        };
        f(&bindings.0.lock().expect("bindings"))
    }

    pub(in crate::node) fn revision(&self, device: &PublicIdentity) -> Option<u64> {
        self.lookup(|entries| {
            entries
                .iter()
                .find(|b| b.device == *device)
                .map(|b| b.revision)
        })
    }

    pub(in crate::node) fn device(&self, user: &str) -> Option<PublicIdentity> {
        self.lookup(|bindings| {
            bindings
                .iter()
                .find(|b| b.device.user_id() == user)
                .map(|b| b.device.clone())
        })
    }

    pub(in crate::node) fn devices(&self, account: &str) -> Vec<PublicIdentity> {
        self.lookup(|bindings| {
            bindings
                .iter()
                .filter(|b| b.account == account)
                .map(|b| b.device.clone())
                .collect()
        })
    }

    pub(in crate::node) fn lease(&self, device: &PublicIdentity) -> Option<Lease> {
        self.lookup(|bindings| {
            bindings
                .iter()
                .find(|b| b.device == *device)
                .map(|b| Lease {
                    binding: b.dial.clone(),
                    revoked: b.lifetime.subscribe(),
                })
        })
    }
}

impl Lease {
    pub(in crate::node) async fn run<T>(&self, operation: impl Future<Output = T>) -> Option<T> {
        let mut revoked = self.revoked.clone();
        tokio::select! {
            biased;
            _ = revoked.changed() => None,
            result = operation => Some(result),
        }
    }

    async fn open(
        &self,
        node: &Node,
        expected: &PublicIdentity,
    ) -> Result<Channel, TransportError> {
        if !node.known_account_allowed(expected) {
            return Err(TransportError::AdmissionDenied);
        }
        let stream = (self.binding)()?
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::NotConnected))??;
        let mut channel = node
            .overlay_channel(stream, expected, Purpose::Sync)
            .await?;
        let generation = channel
            .host_generation()
            .ok_or(TransportError::AdmissionDenied)?;
        let control = node.privacy.clone();
        let revoked = self.revoked.clone();
        channel.set_io_admission(
            control.gate.clone(),
            Arc::new(move || {
                control.generation.load(std::sync::atomic::Ordering::SeqCst) == generation
                    && revoked.has_changed().is_ok()
            }),
        );
        Ok(channel)
    }
}

// Only a missing or unreachable path permits fallback. Authentication,
// policy failures and local admission pressure retain their original meaning.
fn permits_overlay_fallback(error: &TransportError) -> bool {
    remote_dial_timed_out(error)
        || matches!(error, TransportError::Noise(reason) if reason == super::super::NO_PEER_ROUTE)
        || matches!(error, TransportError::Io(err) if matches!(err.kind(),
            io::ErrorKind::ConnectionRefused | io::ErrorKind::TimedOut |
            io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable |
            io::ErrorKind::AddrNotAvailable | io::ErrorKind::NetworkDown))
}

impl Node {
    pub(in crate::node) async fn message_dial(
        &self,
        address: Option<SocketAddr>,
        expected: &PublicIdentity,
        admission: AuthenticationAdmission,
        fresh: bool,
        fallback: Option<&Lease>,
    ) -> Result<(Channel, bool, MessageRoute), TransportError> {
        if let Some(address) = address {
            let direct = async {
                if fresh {
                    self.privacy_dial_with_admission(address, expected, admission)
                        .await
                        .map(|c| (c, false))
                } else {
                    self.privacy_sync_dial_with_admission(address, expected, admission)
                        .await
                }
            };
            let result = if fallback.is_some() {
                timeout(Duration::from_secs(3), direct)
                    .await
                    .unwrap_or_else(|_| Err(TransportError::Io(io::ErrorKind::TimedOut.into())))
            } else {
                direct.await
            };
            match result {
                Ok((channel, reused)) => return Ok((channel, reused, MessageRoute::Direct)),
                Err(err) if fallback.is_none() || !permits_overlay_fallback(&err) => {
                    return Err(err);
                }
                Err(_) => {}
            }
        }
        let route = fallback.ok_or(TransportError::AdmissionDenied)?;
        let channel = route
            .run(Box::pin(route.open(self, expected)))
            .await
            .ok_or(TransportError::AdmissionDenied)??;
        Ok((channel, false, MessageRoute::Embedded))
    }

    /// Reconcile an existing conversation. Direct connections get the first
    /// opportunity on every turn, including after a previous embedded success.
    pub async fn sync_auto(
        self: &Arc<Self>,
        expected: &PublicIdentity,
        conversation: ConversationId,
    ) -> Result<(MessageRoute, OverlaySync), NodeError> {
        let address = self
            .routing_peer(&expected.user_id())
            .filter(|p| p.public == *expected && !p.post_office)
            .map(|p| p.addr);
        let lease = self.privacy.overlay.lease(expected);
        let attempt = async {
            let (mut channel, _, route) = self
                .message_dial(
                    address,
                    expected,
                    AuthenticationAdmission::RecipientDelivery,
                    true,
                    lease.as_ref(),
                )
                .await
                .map_err(transport)?;
            let work = Box::pin(self.overlay_round(&mut channel, conversation));
            let turn = if let Some(lease) = lease.filter(|_| route == MessageRoute::Embedded) {
                lease.run(work).await.ok_or_else(super::retired)??
            } else {
                work.await?
            };
            Ok((route, turn))
        };
        timeout(route_timing::MAX_CONTROL_DEADLINE, attempt)
            .await
            .map_err(|_| super::timed_out())?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::device::DeviceIdentity;
    use crate::node::session_pool::DialFailure;

    #[test]
    fn fallback_requires_a_path_failure() {
        for error in [
            TransportError::AdmissionDenied,
            TransportError::IdentityMismatch,
            TransportError::Noise("bad authentication".into()),
            DialFailure::Peer.transport(),
            DialFailure::Tcp.transport(),
            DialFailure::Authentication.transport(),
        ] {
            assert!(!permits_overlay_fallback(&error));
        }
        for error in [
            TransportError::Io(io::ErrorKind::ConnectionRefused.into()),
            DialFailure::RemoteTimeout.transport(),
            TransportError::Noise(super::super::super::NO_PEER_ROUTE.into()),
        ] {
            assert!(permits_overlay_fallback(&error));
        }
    }

    #[tokio::test]
    async fn replacement_cannot_revive_an_in_flight_binding() {
        let directory = Directory::default();
        let owner = Arc::new(Bindings::default());
        *directory.0.lock().unwrap() = Arc::downgrade(&owner);
        let device = DeviceIdentity::generate().public();
        let binding = |revision| Binding {
            revision,
            device: device.clone(),
            account: "contact".into(),
            peer: "peer".into(),
            dial: Arc::new(|| panic!("only an explicit operation may dial")),
            lifetime: watch::channel(()).0,
        };
        owner.0.lock().unwrap().push(binding(1));
        let old = directory.lease(&device).unwrap();
        assert_eq!(directory.revision(&device), Some(1));
        assert_eq!(directory.devices("contact"), vec![device.clone()]);
        let pending = old.run(std::future::pending::<()>());
        tokio::pin!(pending);
        assert!(futures_util::poll!(&mut pending).is_pending());
        owner.0.lock().unwrap()[0] = binding(2);
        assert!(
            timeout(Duration::from_secs(1), pending)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(directory.revision(&device), Some(2));
        assert_eq!(
            directory
                .lease(&device)
                .unwrap()
                .run(std::future::ready(1))
                .await,
            Some(1)
        );
        drop(owner);
        assert!(directory.device(&device.user_id()).is_none());
    }
}
