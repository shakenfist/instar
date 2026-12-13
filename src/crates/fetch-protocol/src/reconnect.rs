//! Replacing a remote source's connection: who decides, and what bounds it.
//!
//! A fetcher reading over a network cannot make a socket, so when its
//! connection fails it sends a [`ReconnectRequest`] and the privileged side
//! makes the next one. The request arrives on the same socket as the replies,
//! ahead of the reply to whatever read was in flight, so the client that is
//! waiting for that reply is what receives it. A [`Reconnector`] is what the
//! client hands it to.
//!
//! # The bound is on going nowhere, not on how often a connection is replaced
//!
//! A server may close a connection for reasons that have nothing to do with
//! failure: it has served as many requests over it as it allows, or it sat
//! idle between two of the guest's reads for longer than the server keeps an
//! idle connection. An image read a block at a time is tens of thousands of
//! requests, so over the life of one input a healthy source can use up any
//! number of connections, and a bound on that number would be a bound on the
//! size of image that can be read.
//!
//! What must be bounded is a source that takes connection after connection
//! and answers nothing over any of them. So the count that matters is of
//! connections made *since the source last answered a request*, and the same
//! for the time spent making them. Both start again whenever a request is
//! answered, and that is something only this side of the socket can know
//! without taking the fetcher's word for it: the client sees the reply, with
//! a status it has checked and the bytes it asked for. A connection merely
//! being established is not progress -- a server that accepts and hangs up
//! would then be retried for ever.
//!
//! # One number, used by both ends
//!
//! The fetcher owns the retrying, because it owns the request; the privileged
//! side owns the connecting. Each needs a bound, and two bounds chosen
//! separately would compete: whichever was smaller would be the real one and
//! the other a comment. [`MAX_UNANSWERED_CONNECTIONS`] is both. The fetcher
//! gives one read that many attempts, each over at most one new connection,
//! and the privileged side refuses a connection past that many with no
//! answer between them. A fetcher that keeps to its own bound never meets
//! the privileged side's, which is then exactly what it should be: the limit
//! on a fetcher that does not.

use std::fmt;
use std::io;
use std::time::Duration;

use crate::socket::SeqPacketSocket;
use crate::wire::ReconnectRequest;

/// How many connections a source may be given, one after another, without
/// answering a request over any of them.
///
/// Four: the one a request was first tried over and three replacements. A
/// source that has dropped four connections in a row without answering is
/// not one the next connection will fix, and each replacement costs a round
/// trip to the privileged side and a handshake with the source, so a larger
/// number buys a longer wait rather than a better chance.
///
/// See the module documentation for why both ends use this one number.
pub const MAX_UNANSWERED_CONNECTIONS: u32 = 4;

/// How long one connection attempt to a remote source may take.
///
/// A deliberate bound rather than the kernel's own, which is a TCP
/// retransmission schedule measured in minutes: an address that is not
/// answering is a failure, and finding that out quickly is what leaves room
/// for the replacements.
///
/// Here rather than in the privileged side that enforces it for the same
/// reason as the number above: the fetcher's per-read budget has to leave
/// room for one of these inside the reply window, and a budget computed
/// against a copy of this number would keep agreeing with the copy after the
/// original moved. The fetcher asserts that relation against this constant.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The privileged side's means of replacing a remote source's connection.
///
/// Held by the protocol client, which is where requests for a replacement
/// arrive and where a request being answered is observed.
pub trait Reconnector: fmt::Debug + Send {
    /// Answer `request` on `socket`: a [`crate::ReconnectReply`] carrying a
    /// new connection, or one refusing.
    ///
    /// `patience` is what is left of the deadline of the read this arrived
    /// during. Making the connection must not take longer, or a fetcher could
    /// hold the privileged side past a deadline by asking for connections.
    ///
    /// A refusal is an answer and not an error. An error is a failure to say
    /// anything at all, which leaves the fetcher waiting and ends the client.
    fn reconnect(
        &mut self,
        socket: &SeqPacketSocket,
        request: &ReconnectRequest,
        patience: Duration,
    ) -> io::Result<()>;

    /// The source answered a request: the client has a reply whose status it
    /// checked and whose bytes are the ones it asked for.
    ///
    /// This is what starts the count of unanswered connections again.
    fn progressed(&mut self);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        FetchClient, InitReply, InitRequest, ReadReply, ReadRequest, ReconnectReply, Status,
        RECONNECT_REPLY_LEN,
    };
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::Instant;

    const BLOCK: u32 = 4096;
    const CAPACITY: u64 = 1 << 20;

    /// What a reconnector was asked and told, for a test to read afterwards.
    #[derive(Debug, Default)]
    struct Seen {
        /// The attempt number of each request, in order.
        asked: Vec<u32>,
        /// The patience each request was given.
        patience: Vec<Duration>,
        /// How many times progress was reported.
        progressed: usize,
    }

    /// A reconnector that connects to nothing: it records what it was asked
    /// and answers every request with a refusal. The client does not care
    /// what the answer is, only that there was one.
    #[derive(Debug)]
    struct Recording(Arc<Mutex<Seen>>);

    impl Reconnector for Recording {
        fn reconnect(
            &mut self,
            socket: &SeqPacketSocket,
            request: &ReconnectRequest,
            patience: Duration,
        ) -> io::Result<()> {
            let mut seen = self.0.lock().expect("the lock is not poisoned");
            seen.asked.push(request.attempt);
            seen.patience.push(patience);
            socket.send(&ReconnectReply::new(request.id, Status::Network).encode())
        }

        fn progressed(&mut self) {
            self.0.lock().expect("the lock is not poisoned").progressed += 1;
        }
    }

    /// The fetcher's half: ask for a replacement and wait for the answer.
    fn ask(socket: &SeqPacketSocket, attempt: u32) {
        socket
            .send(&ReconnectRequest::new(u64::from(attempt), attempt).encode())
            .expect("peer: ask");
        let mut buf = [0u8; RECONNECT_REPLY_LEN];
        let len = socket.recv(&mut buf).expect("peer: the answer");
        let reply = ReconnectReply::decode(&buf[..len]).expect("peer: a reconnect reply");
        assert_eq!(reply.id, u64::from(attempt));
    }

    /// The next read request, or `None` once the client has hung up.
    fn next_read(socket: &SeqPacketSocket) -> Option<ReadRequest> {
        let mut buf = [0u8; 64];
        match socket.recv(&mut buf) {
            Ok(0) | Err(_) => None,
            Ok(len) => Some(ReadRequest::decode(&buf[..len], BLOCK).expect("peer: a read")),
        }
    }

    /// Answer a read with `status` and as many bytes as it asked for.
    fn answer(socket: &SeqPacketSocket, request: &ReadRequest, status: Status) {
        let payload = vec![0x5au8; request.length as usize];
        let reply = ReadReply::new(request.id, status, request.length);
        socket
            .send(&reply.encode_datagram(&payload).expect("peer: encode"))
            .expect("peer: reply");
    }

    /// Run `script` as the fetcher on one end of a pair and hand back the
    /// other end. The script receives the init request itself, so it can ask
    /// for a connection before answering it.
    fn peer<F>(script: F) -> (SeqPacketSocket, JoinHandle<()>)
    where
        F: FnOnce(&SeqPacketSocket) + Send + 'static,
    {
        let (ours, theirs) = SeqPacketSocket::pair().expect("a socket pair");
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 64];
            let len = theirs.recv(&mut buf).expect("peer: init request");
            InitRequest::decode(&buf[..len]).expect("peer: decode init");
            script(&theirs);
        });
        (ours, handle)
    }

    fn init_ok(socket: &SeqPacketSocket) {
        socket
            .send(&InitReply::new(Status::Ok, BLOCK, CAPACITY).encode())
            .expect("peer: init reply");
    }

    fn recording() -> (Box<dyn Reconnector>, Arc<Mutex<Seen>>) {
        let seen = Arc::new(Mutex::new(Seen::default()));
        (Box::new(Recording(Arc::clone(&seen))), seen)
    }

    /// A request for a connection that arrives where a reply was expected is
    /// answered, and the reply that follows it is still the reply: during the
    /// init exchange, and during a read.
    #[test]
    fn a_request_for_a_connection_is_answered_and_the_reply_still_arrives() {
        let (socket, handle) = peer(|socket| {
            ask(socket, 1);
            init_ok(socket);
            let first = next_read(socket).expect("a first read");
            ask(socket, 2);
            ask(socket, 3);
            answer(socket, &first, Status::Ok);
            let second = next_read(socket).expect("a second read");
            answer(socket, &second, Status::Ok);
            assert!(next_read(socket).is_none());
        });
        let (reconnector, seen) = recording();
        let mut client = FetchClient::with_reconnector(socket, reconnector).expect("init");
        {
            let seen = seen.lock().expect("the lock is not poisoned");
            assert_eq!(seen.asked, vec![1]);
            // The init reply was `Ok`, which for a remote source means the
            // source answered the request that sized it.
            assert_eq!(seen.progressed, 1);
        }

        let mut buf = [0u8; 512];
        client.read_at(0, &mut buf).expect("the first read");
        assert_eq!(buf, [0x5au8; 512]);
        {
            let seen = seen.lock().expect("the lock is not poisoned");
            assert_eq!(seen.asked, vec![1, 2, 3]);
            assert_eq!(seen.progressed, 2);
        }
        client.read_at(512, &mut buf).expect("the second read");
        assert_eq!(seen.lock().expect("the lock is not poisoned").progressed, 3);

        drop(client);
        handle.join().expect("peer thread");
    }

    /// Progress is reported once per block answered, because a block is what
    /// a fetcher answers: a read of several blocks is several answers.
    #[test]
    fn every_block_answered_is_progress() {
        let (socket, handle) = peer(|socket| {
            init_ok(socket);
            while let Some(request) = next_read(socket) {
                answer(socket, &request, Status::Ok);
            }
        });
        let (reconnector, seen) = recording();
        let mut client = FetchClient::with_reconnector(socket, reconnector).expect("init");
        let mut buf = vec![0u8; 3 * BLOCK as usize];
        client.read_at(0, &mut buf).expect("a three-block read");
        assert_eq!(seen.lock().expect("the lock is not poisoned").progressed, 4);
        drop(client);
        handle.join().expect("peer thread");
    }

    /// Only an answer is progress. A reply that carries an error status, or
    /// the wrong number of bytes, is the fetcher saying something, and a
    /// fetcher that could reset the count by saying something could reset it
    /// for ever.
    #[test]
    fn a_reply_that_is_not_an_answer_is_not_progress() {
        for wrong in ["status", "length"] {
            let (socket, handle) = peer(move |socket| {
                init_ok(socket);
                let request = next_read(socket).expect("a read");
                if wrong == "status" {
                    answer(socket, &request, Status::Network);
                } else {
                    let reply = ReadReply::new(request.id, Status::Ok, request.length - 1);
                    let payload = vec![0u8; request.length as usize - 1];
                    socket
                        .send(&reply.encode_datagram(&payload).expect("peer: encode"))
                        .expect("peer: reply");
                }
            });
            let (reconnector, seen) = recording();
            let mut client = FetchClient::with_reconnector(socket, reconnector).expect("init");
            let mut buf = [0u8; 512];
            client.read_at(0, &mut buf).expect_err("not an answer");
            assert_eq!(
                seen.lock().expect("the lock is not poisoned").progressed,
                1,
                "a reply with the wrong {wrong} was counted as progress"
            );
            drop(client);
            handle.join().expect("peer thread");
        }
    }

    /// A refused init is not progress either: the source answered nothing.
    #[test]
    fn a_refused_init_is_not_progress() {
        let (socket, handle) = peer(|socket| {
            ask(socket, 1);
            socket
                .send(&InitReply::new(Status::Network, 0, 0).encode())
                .expect("peer: init reply");
        });
        let (reconnector, seen) = recording();
        FetchClient::with_reconnector(socket, reconnector).expect_err("a refused init");
        let seen = seen.lock().expect("the lock is not poisoned");
        assert_eq!(seen.asked, vec![1]);
        assert_eq!(seen.progressed, 0);
        drop(seen);
        handle.join().expect("peer thread");
    }

    /// A client for a source with no connection has nothing to answer the
    /// request with, so the request is what it looks like from there: a
    /// datagram that is not the reply, and the end of the exchange.
    #[test]
    fn a_client_with_no_reconnector_refuses_the_request() {
        let (socket, handle) = peer(|socket| {
            init_ok(socket);
            let _request = next_read(socket).expect("a read");
            socket
                .send(&ReconnectRequest::new(9, 1).encode())
                .expect("peer: ask");
            // Nothing answers, and the client hangs up.
            assert!(next_read(socket).is_none());
        });
        let mut client = FetchClient::new(socket).expect("init");
        let mut buf = [0u8; 512];
        let err = client.read_at(0, &mut buf).expect_err("not a reply");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
        assert!(
            err.to_string().contains("no connection to replace"),
            "{err}"
        );
        let again = client.read_at(0, &mut buf).expect_err("the client is done");
        assert_eq!(again.kind(), io::ErrorKind::BrokenPipe, "{again}");
        drop(client);
        handle.join().expect("peer thread");
    }

    /// A peer that asks for one connection after another, and never answers
    /// the read, is spending the read's own deadline. It gets every request
    /// answered and still cannot hold the client past the time one read is
    /// given.
    #[test]
    fn asking_for_connections_does_not_extend_a_read() {
        let (socket, handle) = peer(|socket| {
            init_ok(socket);
            let _request = next_read(socket).expect("a read");
            let mut buf = [0u8; RECONNECT_REPLY_LEN];
            for attempt in 1.. {
                if socket
                    .send(&ReconnectRequest::new(u64::from(attempt), attempt).encode())
                    .is_err()
                {
                    return;
                }
                match socket.recv(&mut buf) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        let (reconnector, seen) = recording();
        let mut client = FetchClient::with_reconnector(socket, reconnector).expect("init");
        let allowed = Duration::from_millis(300);
        client.set_reply_timeout(allowed).expect("a short timeout");

        let started = Instant::now();
        let mut buf = [0u8; 512];
        let err = client
            .read_at(0, &mut buf)
            .expect_err("the deadline passes");
        let took = started.elapsed();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        assert!(took < allowed * 4, "the read was held for {took:?}");

        let seen = seen.lock().expect("the lock is not poisoned");
        assert!(seen.asked.len() > 3, "{:?}", seen.asked.len());
        // What each request was given shrank with the deadline: none was
        // handed more time than the read had left.
        assert!(seen.patience.iter().all(|patience| *patience <= allowed));
        assert!(seen.patience.windows(2).all(|pair| pair[1] <= pair[0]));
        assert_eq!(seen.progressed, 1, "only the init was an answer");
        drop(seen);
        drop(client);
        handle.join().expect("peer thread");
    }
}
