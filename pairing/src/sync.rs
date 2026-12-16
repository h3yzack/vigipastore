use crate::{
    exchange::current_hello,
    history::change_hash,
    wire::{MAX_BATCH, MAX_FRAME},
    Channel, Cursor, Membership, Message, PairingError, SyncHello, TlsMode,
};
use std::io::{Read, Write};

/// Scoped to one authorized peer and vault. Reads must expose only verified,
/// durable history and must stop at the session's advertised high-water marks.
pub trait SyncBackend {
    fn cursors(&mut self) -> Result<Vec<Cursor>, PairingError>;
    fn known_hash(&mut self, origin: [u8; 16], counter: u64) -> Result<[u8; 32], PairingError>;
    /// Bound the returned signed bytes to one frame and at most max_count rows.
    fn read_range(
        &mut self,
        origin: [u8; 16],
        first: u64,
        max_count: u8,
    ) -> Result<Vec<Vec<u8>>, PairingError>;
    /// Authenticate and persist the contiguous prefix, including protected
    /// marks. A shorter prefix (possibly empty) signals a missing parent.
    fn commit(&mut self, entries: &[Vec<u8>]) -> Result<usize, PairingError>;
    /// Record a verified peer receipt idempotently, without pruning.
    fn acknowledge(&mut self, cursor: Cursor) -> Result<(), PairingError>;
    fn revoked_offset(&mut self, _origin: [u8; 16]) -> Result<u64, PairingError> {
        Err(PairingError::Reconciliation)
    }
    fn stage_revoked(
        &mut self,
        _origin: [u8; 16],
        _first: u64,
        _entries: &[Vec<u8>],
    ) -> Result<(), PairingError> {
        Err(PairingError::Reconciliation)
    }
}

/// Call after verify_membership on an initialized phone.
pub fn sync_on_phone(
    channel: &mut Channel,
    membership: &Membership,
    backend: &mut impl SyncBackend,
) -> Result<(), PairingError> {
    if channel.mode() != TlsMode::Reconnect
        || channel.peer_spki() != membership.group().administrator.tls_spki
    {
        return Err(PairingError::Unauthorized);
    }
    exchange(channel, membership, None, backend)
}

/// The dispatcher has already consumed the phone's post-membership type 10.
/// A type 17 instead remains the first-transfer path.
pub fn sync_on_mac(
    channel: &mut Channel,
    membership: &Membership,
    hello: SyncHello,
    backend: &mut impl SyncBackend,
) -> Result<(), PairingError> {
    if channel.mode() != TlsMode::Reconnect
        || !membership
            .active_grants()
            .any(|grant| grant.peer.tls_spki == channel.peer_spki())
    {
        return Err(PairingError::Unauthorized);
    }
    exchange(channel, membership, Some(hello), backend)
}

fn read(channel: &mut (impl Read + Write)) -> Result<Message, PairingError> {
    match Message::read(channel)? {
        Message::Error(8) => Err(PairingError::Reconciliation),
        message => Ok(message),
    }
}

fn exchange(
    channel: &mut (impl Read + Write),
    membership: &Membership,
    phone_hello: Option<SyncHello>,
    backend: &mut impl SyncBackend,
) -> Result<(), PairingError> {
    let result = (|| {
        let mac = phone_hello.is_some();
        let mut local = backend.cursors()?;
        local.sort_by_key(|c| c.origin);
        let send_hello = |channel: &mut _| {
            let mut hello = current_hello(membership);
            hello.cursors = local.clone();
            Message::SyncHello(hello).write(channel)
        };
        let mut peer = match phone_hello {
            Some(peer) => peer,
            None => {
                send_hello(channel)?;
                let Message::SyncHello(peer) = read(channel)? else {
                    return Err(PairingError::Invalid);
                };
                peer
            }
        };
        let remote = std::mem::take(&mut peer.cursors);
        if peer != current_hello(membership)
            || local.iter().chain(&remote).any(|cursor| {
                if let Some(cutoff) = membership.revocation(cursor.origin) {
                    cursor.counter != cutoff.cutoff_counter || cursor.hash != cutoff.cutoff_hash
                } else {
                    membership
                        .authorized_peer(cursor.origin, peer.index)
                        .is_none()
                }
            })
        {
            return Err(PairingError::Unauthorized);
        }
        for cursor in &remote {
            if let Some(local_tip) = local
                .iter()
                .find(|candidate| candidate.origin == cursor.origin)
            {
                let hash = match cursor.counter.cmp(&local_tip.counter) {
                    std::cmp::Ordering::Equal => local_tip.hash,
                    std::cmp::Ordering::Less => {
                        backend.known_hash(cursor.origin, cursor.counter)?
                    }
                    std::cmp::Ordering::Greater => continue,
                };
                if hash != cursor.hash {
                    return Err(PairingError::Reconciliation);
                }
            }
        }
        // A durable matching cursor also recovers a lost acknowledgement.
        for cursor in &remote {
            if cursor.counter <= tip(&local, cursor) {
                backend.acknowledge(*cursor)?;
            }
        }
        // Both directions use the initial snapshots. Never echo freshly
        // received changes or race a new edit into the second direction.
        if mac {
            send_hello(channel)?;
            stage_cutoffs(channel, backend, membership, &remote, &local, true)?;
            transfer(channel, backend, &remote, &local, true)?;
            stage_cutoffs(channel, backend, membership, &local, &remote, false)?;
            transfer(channel, backend, &local, &remote, false)
        } else {
            stage_cutoffs(channel, backend, membership, &local, &remote, false)?;
            transfer(channel, backend, &local, &remote, false)?;
            stage_cutoffs(channel, backend, membership, &remote, &local, true)?;
            transfer(channel, backend, &remote, &local, true)
        }
    })();
    if result == Err(PairingError::Reconciliation) {
        let _ = Message::Error(8).write(channel);
    }
    result
}

fn tip(cursors: &[Cursor], target: &Cursor) -> u64 {
    cursors
        .iter()
        .find(|c| c.origin == target.origin)
        .map_or(0, |c| c.counter)
}

struct Range {
    target: Cursor,
    first: u64,
}

impl Range {
    fn limit(&self) -> u8 {
        (self.target.counter + 1 - self.first).min(u64::from(MAX_BATCH)) as u8
    }

    fn pull(&self, channel: &mut (impl Read + Write)) -> Result<Vec<Vec<u8>>, PairingError> {
        Message::ChangeRequest {
            origin: self.target.origin,
            first: self.first,
            max_count: self.limit(),
        }
        .write(channel)?;
        let Message::ChangeBatch {
            origin,
            first,
            entries,
        } = read(channel)?
        else {
            return Err(PairingError::Invalid);
        };
        if origin != self.target.origin
            || first != self.first
            || entries.len() > usize::from(self.limit())
        {
            return Err(PairingError::Invalid);
        }
        if first + entries.len() as u64 - 1 == self.target.counter
            && change_hash(entries.last().unwrap()) != self.target.hash
        {
            return Err(PairingError::Reconciliation);
        }
        Ok(entries)
    }

    fn receive(
        &self,
        channel: &mut (impl Read + Write),
        backend: &mut impl SyncBackend,
    ) -> Result<usize, PairingError> {
        let entries = self.pull(channel)?;
        let origin = self.target.origin;
        let first = self.first;
        let committed = match backend.commit(&entries) {
            Err(PairingError::MissingDependency) => 0,
            result => result?,
        };
        if committed > 0 {
            let entry = entries.get(committed - 1).ok_or(PairingError::Invalid)?;
            Message::DurableAck(Cursor {
                origin,
                counter: first + committed as u64 - 1,
                hash: change_hash(entry),
            })
            .write(channel)?;
        }
        Ok(committed)
    }

    fn send(
        &self,
        channel: &mut (impl Read + Write),
        backend: &mut impl SyncBackend,
        pending: &mut Option<Message>,
    ) -> Result<usize, PairingError> {
        let request = match pending.take() {
            Some(request) => request,
            None => read(channel)?,
        };
        let Message::ChangeRequest {
            origin,
            first,
            max_count,
        } = request
        else {
            return Err(PairingError::Invalid);
        };
        if origin != self.target.origin || first != self.first || max_count > self.limit() {
            return Err(PairingError::Invalid);
        }
        let entries = send_batch(channel, backend, origin, first, max_count)?;
        match read(channel)? {
            Message::DurableAck(cursor) => {
                if cursor.origin != origin
                    || !(first..first + entries.len() as u64).contains(&cursor.counter)
                    || change_hash(&entries[(cursor.counter - first) as usize]) != cursor.hash
                {
                    return Err(PairingError::Invalid);
                }
                backend.acknowledge(cursor)?;
                Ok((cursor.counter - first + 1) as usize)
            }
            request @ Message::ChangeRequest { .. } => {
                // No durable prefix. The next request must be for the next
                // scheduled origin, checked before reading any more history.
                *pending = Some(request);
                Ok(0)
            }
            _ => Err(PairingError::Invalid),
        }
    }
}

fn send_batch(
    channel: &mut (impl Read + Write),
    backend: &mut impl SyncBackend,
    origin: [u8; 16],
    first: u64,
    max_count: u8,
) -> Result<Vec<Vec<u8>>, PairingError> {
    let mut entries = backend.read_range(origin, first, max_count)?;
    if entries.is_empty() || entries.len() > usize::from(max_count) {
        return Err(PairingError::Invalid);
    }
    let mut size = entries.iter().map(Vec::len).sum::<usize>();
    // CBOR [1,13,[origin,first,entries]] including the two array headers,
    // the byte-string origin and shortest integer/array encodings.
    while !entries.is_empty()
        && size + 21 + minicbor::len(first) + minicbor::len(entries.len()) > MAX_FRAME
    {
        size -= entries.pop().unwrap().len();
    }
    if entries.is_empty() {
        return Err(PairingError::Invalid);
    }
    let batch = Message::ChangeBatch {
        origin,
        first,
        entries,
    };
    batch.write(channel)?;
    let Message::ChangeBatch { entries, .. } = batch else {
        unreachable!()
    };
    Ok(entries)
}

// Both endpoints derive this preflight from their frozen cursors. It moves
// signed proof into staging without acknowledging or applying record changes.
fn stage_cutoffs(
    channel: &mut (impl Read + Write),
    backend: &mut impl SyncBackend,
    membership: &Membership,
    source: &[Cursor],
    destination: &[Cursor],
    receiving: bool,
) -> Result<(), PairingError> {
    for &target in source.iter().filter(|cursor| {
        membership.revocation(cursor.origin).is_some() && tip(destination, cursor) < cursor.counter
    }) {
        if receiving {
            let offset = backend.revoked_offset(target.origin)?;
            let mut first = (offset + 1).min(target.counter);
            while first <= target.counter {
                let entries = Range { target, first }.pull(channel)?;
                backend.stage_revoked(target.origin, first, &entries)?;
                first += entries.len() as u64;
            }
        } else {
            let mut expected = None;
            loop {
                let Message::ChangeRequest {
                    origin,
                    first,
                    max_count,
                } = read(channel)?
                else {
                    return Err(PairingError::Invalid);
                };
                if origin != target.origin
                    || first > target.counter
                    || expected.is_some_and(|previous| previous != first)
                    || max_count > (Range { target, first }).limit()
                {
                    return Err(PairingError::Invalid);
                }
                let count = send_batch(channel, backend, origin, first, max_count)?.len() as u64;
                if first + count > target.counter {
                    break;
                }
                expected = Some(first + count);
            }
        }
    }
    Ok(())
}

// Both peers walk the same sorted ranges. One batch per origin per pass
// bounds retries and permits cross-origin parents to arrive before retry.
fn transfer(
    channel: &mut (impl Read + Write),
    backend: &mut impl SyncBackend,
    source: &[Cursor],
    destination: &[Cursor],
    receiving: bool,
) -> Result<(), PairingError> {
    let mut ranges: Vec<_> = source
        .iter()
        .filter_map(|target| {
            let first = tip(destination, target) + 1;
            (first <= target.counter).then_some(Range {
                target: *target,
                first,
            })
        })
        .collect();
    let mut pending = None;
    while !ranges.is_empty() {
        let mut progress = false;
        for range in &mut ranges {
            let count = if receiving {
                range.receive(channel, backend)?
            } else {
                range.send(channel, backend, &mut pending)?
            };
            range.first += count as u64;
            progress |= count > 0;
        }
        if !progress {
            return Err(PairingError::Reconciliation);
        }
        ranges.retain(|range| range.first <= range.target.counter);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        inspect_change, serve_membership, verify_membership, DeviceKeys, Grant, Group, History,
    };
    use std::{collections::BTreeMap, net::TcpListener};

    struct Store {
        history: History,
        rows: BTreeMap<[u8; 16], Vec<Vec<u8>>>,
        receipts: Vec<Cursor>,
        staged: Vec<Vec<u8>>,
        blocked: bool,
    }

    impl Store {
        fn new(membership: &Membership) -> Self {
            Self {
                history: History::new(membership.clone()),
                rows: BTreeMap::new(),
                receipts: Vec::new(),
                staged: Vec::new(),
                blocked: false,
            }
        }
        fn sign(&mut self, keys: &DeviceKeys, id: u8) {
            let entry = self
                .history
                .sign([id; 16], Some(([id; 24], &[id; 32])), keys)
                .unwrap();
            self.rows.entry(keys.peer().id).or_default().push(entry);
        }
    }

    impl SyncBackend for Store {
        fn cursors(&mut self) -> Result<Vec<Cursor>, PairingError> {
            Ok(self
                .rows
                .keys()
                .map(|&origin| {
                    let (counter, hash) = self.history.tip(origin);
                    Cursor {
                        origin,
                        counter,
                        hash,
                    }
                })
                .collect())
        }
        fn known_hash(&mut self, origin: [u8; 16], counter: u64) -> Result<[u8; 32], PairingError> {
            self.history
                .known_hash(origin, counter)
                .ok_or(PairingError::Invalid)
        }
        fn read_range(
            &mut self,
            origin: [u8; 16],
            first: u64,
            max_count: u8,
        ) -> Result<Vec<Vec<u8>>, PairingError> {
            Ok(self.rows[&origin]
                .iter()
                .skip(first as usize - 1)
                .take(max_count as usize)
                .cloned()
                .collect())
        }
        fn commit(&mut self, entries: &[Vec<u8>]) -> Result<usize, PairingError> {
            for (n, entry) in entries.iter().enumerate() {
                match self.history.replay(entry) {
                    Err(PairingError::MissingDependency) => {
                        self.blocked = true;
                        return Ok(n);
                    }
                    result => {
                        result?;
                    }
                }
                self.rows
                    .entry(inspect_change(entry)?.id.0)
                    .or_default()
                    .push(entry.clone());
            }
            Ok(entries.len())
        }
        fn revoked_offset(&mut self, _origin: [u8; 16]) -> Result<u64, PairingError> {
            Ok(self.staged.len() as u64)
        }
        fn stage_revoked(
            &mut self,
            _origin: [u8; 16],
            first: u64,
            entries: &[Vec<u8>],
        ) -> Result<(), PairingError> {
            if first != self.staged.len() as u64 + 1 {
                return Err(PairingError::Invalid);
            }
            self.staged.extend_from_slice(entries);
            Ok(())
        }
        fn acknowledge(&mut self, cursor: Cursor) -> Result<(), PairingError> {
            self.receipts.push(cursor);
            Ok(())
        }
    }

    fn setup() -> (DeviceKeys, DeviceKeys, DeviceKeys, Membership) {
        let admin = DeviceKeys::generate().unwrap();
        let phone = DeviceKeys::generate().unwrap();
        let third = DeviceKeys::generate().unwrap();
        let group = Group {
            id: [3; 16],
            vault: [5; 16],
            administrator: admin.peer(),
        };
        let mut membership = Membership::create(group, [6; 32], admin.signing()).unwrap();
        for (key, name) in [(&phone, "Phone"), (&third, "Third")] {
            membership = membership
                .propose_grant(
                    Grant {
                        peer: key.peer(),
                        name: name.to_owned(),
                        transcript_hash: key.peer().tls_spki,
                    },
                    admin.signing(),
                )
                .unwrap();
        }
        (admin, phone, third, membership)
    }

    #[derive(Default)]
    struct Script {
        input: std::io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for Script {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(buf)
        }
    }
    impl Write for Script {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.output.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn forged_or_out_of_range_receipts_are_never_persisted() {
        let (admin, phone, _, membership) = setup();
        let mut source = Store::new(&membership);
        source.sign(&admin, 1);
        let target = source.cursors().unwrap()[0];
        for forged in [
            Cursor {
                hash: [0; 32],
                ..target
            },
            Cursor {
                counter: 2,
                ..target
            },
            Cursor {
                origin: phone.peer().id,
                ..target
            },
        ] {
            let mut script = Script::default();
            Message::ChangeRequest {
                origin: target.origin,
                first: 1,
                max_count: 1,
            }
            .write(script.input.get_mut())
            .unwrap();
            Message::DurableAck(forged)
                .write(script.input.get_mut())
                .unwrap();
            assert_eq!(
                transfer(&mut script, &mut source, &[target], &[], false),
                Err(PairingError::Invalid)
            );
            assert!(source.receipts.is_empty());
        }
    }

    #[test]
    fn unavailable_parent_acknowledges_only_durable_prefix_then_stops() {
        let (admin, phone, _, membership) = setup();
        let mut source = Store::new(&membership);
        source.sign(&phone, 1);
        source.sign(&admin, 2);
        source.sign(&phone, 2);
        let origin = phone.peer().id;
        let target = source
            .cursors()
            .unwrap()
            .into_iter()
            .find(|c| c.origin == origin)
            .unwrap();
        let mut script = Script::default();
        for first in 1..=2 {
            Message::ChangeBatch {
                origin,
                first,
                entries: source.read_range(origin, first, 2).unwrap(),
            }
            .write(script.input.get_mut())
            .unwrap();
        }
        let mut receiver = Store::new(&membership);
        assert_eq!(
            transfer(&mut script, &mut receiver, &[target], &[], true),
            Err(PairingError::Reconciliation)
        );
        assert_eq!(receiver.history.len(), 1);
        let mut replies = script.output.as_slice();
        assert!(matches!(
            Message::read(&mut replies),
            Ok(Message::ChangeRequest { first: 1, .. })
        ));
        assert!(matches!(
            Message::read(&mut replies),
            Ok(Message::DurableAck(Cursor { counter: 1, .. }))
        ));
        assert!(matches!(
            Message::read(&mut replies),
            Ok(Message::ChangeRequest { first: 2, .. })
        ));
        assert!(replies.is_empty());
    }

    #[test]
    fn cutoff_preflight_resumes_staging_without_sending_a_receipt() {
        let (admin, phone, _, membership) = setup();
        let origin = phone.peer().id;
        let mut sender = Store::new(&membership);
        sender.sign(&phone, 1);
        sender.sign(&phone, 2);
        let target = sender.cursors().unwrap()[0];
        let updated = membership
            .propose_revoke(
                crate::Revoke {
                    device: origin,
                    cutoff_counter: target.counter,
                    cutoff_hash: target.hash,
                },
                admin.signing(),
            )
            .unwrap();
        sender.history.extend_membership(updated.clone()).unwrap();
        let mut receiver = Store::new(&updated);
        let bytes = &sender.rows[&origin];
        receiver.staged.push(bytes[0].clone());
        let mut script = Script::default();
        Message::ChangeBatch {
            origin,
            first: 2,
            entries: vec![bytes[1].clone()],
        }
        .write(script.input.get_mut())
        .unwrap();

        stage_cutoffs(&mut script, &mut receiver, &updated, &[target], &[], true).unwrap();
        assert_eq!(receiver.staged, *bytes);
        assert_eq!(receiver.history.tip(origin).0, 0);
        let mut sent = script.output.as_slice();
        assert!(matches!(
            Message::read(&mut sent),
            Ok(Message::ChangeRequest { first: 2, .. })
        ));
        assert!(sent.is_empty());

        let mut script = Script::default();
        Message::ChangeRequest {
            origin,
            first: 2,
            max_count: 1,
        }
        .write(script.input.get_mut())
        .unwrap();
        stage_cutoffs(&mut script, &mut sender, &updated, &[target], &[], false).unwrap();
        let mut sent = script.output.as_slice();
        assert!(matches!(
            Message::read(&mut sent),
            Ok(Message::ChangeBatch { first: 2, .. })
        ));
        assert!(sent.is_empty());
        assert!(sender.receipts.is_empty());
    }

    #[test]
    fn pinned_exchange_rotates_dependencies_retries_receipts_and_rejects_forks() {
        let (admin, phone, third, membership) = setup();
        let group = membership.group().clone();
        let grant = membership.grants().next().unwrap();
        let run = |mac: &mut Store, mobile: &mut Store| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            std::thread::scope(|scope| {
                let server = scope.spawn(|| {
                    let (stream, _) = listener.accept().unwrap();
                    let mut channel =
                        Channel::accept(stream, admin.tls(), false, vec![phone.peer().tls_spki])
                            .unwrap();
                    serve_membership(&mut channel, &membership).unwrap();
                    let Message::SyncHello(hello) = Message::read(&mut channel).unwrap() else {
                        panic!()
                    };
                    sync_on_mac(&mut channel, &membership, hello, mac)
                });
                let mut channel = Channel::connect(
                    address,
                    TlsMode::Reconnect,
                    phone.tls(),
                    admin.peer().tls_spki,
                )
                .unwrap();
                let verified = verify_membership(&mut channel, &group, grant, None).unwrap();
                let result = sync_on_phone(&mut channel, &verified, mobile);
                assert_eq!(server.join().unwrap(), result);
                result
            })
        };
        let mut mac = Store::new(&membership);
        let mut mobile = Store::new(&membership);
        let (first, last) = if phone.peer().id < third.peer().id {
            (&phone, &third)
        } else {
            (&third, &phone)
        };
        mobile.sign(last, 1);
        mobile.sign(first, 1);
        for id in 2..=66 {
            mac.sign(&admin, id);
        }
        run(&mut mac, &mut mobile).unwrap();
        assert!(mac.blocked);
        assert_eq!(mac.rows, mobile.rows);
        assert_eq!(
            mac.receipts.iter().map(|c| c.counter).collect::<Vec<_>>(),
            vec![64, 65]
        );
        mac.receipts.clear();
        run(&mut mac, &mut mobile).unwrap();
        assert_eq!(mac.receipts.len(), 3);
        mobile.sign(&phone, 70);
        mac.sign(&phone, 71);
        assert_eq!(
            run(&mut mac, &mut mobile),
            Err(PairingError::Reconciliation)
        );
    }
}
