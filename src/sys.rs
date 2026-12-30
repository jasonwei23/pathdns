//! Small, safe wrappers around the Linux C ABI used by pathdns.
//!
//! Keeping pointer construction, file-descriptor ownership transfer and libc calls
//! here makes the rest of the program ordinary safe Rust.  Every public function in
//! this module owns or borrows all memory touched by the kernel for the full syscall.

use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::io;
use std::mem;
use std::net::SocketAddr;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

/// Create a close-on-exec socket and immediately take ownership of its descriptor.
pub(crate) fn socket(
    domain: libc::c_int,
    ty: libc::c_int,
    protocol: libc::c_int,
) -> io::Result<OwnedFd> {
    // SAFETY: `socket` has no memory arguments.  A non-negative result is a new,
    // uniquely-owned descriptor, transferred to OwnedFd exactly once below.
    let fd = unsafe { libc::socket(domain, ty | libc::SOCK_CLOEXEC, protocol) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful socket call returned a fresh owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Keep the concrete address alive until bind or send completes. Only the
/// active payload (never the Rust enum layout) crosses the ABI boundary.
#[derive(Clone, Copy)]
enum InetAddr {
    V4(libc::sockaddr_in),
    V6(libc::sockaddr_in6),
}

impl From<SocketAddr> for InetAddr {
    fn from(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(a) => Self::V4(libc::sockaddr_in {
                sin_family: libc::AF_INET as _,
                sin_port: a.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(a.ip().octets()),
                },
                sin_zero: [0; 8],
            }),
            SocketAddr::V6(a) => Self::V6(libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as _,
                sin6_port: a.port().to_be(),
                sin6_flowinfo: a.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: a.ip().octets(),
                },
                sin6_scope_id: a.scope_id(),
            }),
        }
    }
}

impl InetAddr {
    fn parts(&mut self) -> (*mut libc::c_void, libc::socklen_t) {
        match self {
            Self::V4(a) => (std::ptr::from_mut(a).cast(), mem::size_of_val(a) as _),
            Self::V6(a) => (std::ptr::from_mut(a).cast(), mem::size_of_val(a) as _),
        }
    }
}

pub(crate) fn bind_inet(fd: RawFd, addr: SocketAddr) -> io::Result<()> {
    let mut addr = InetAddr::from(addr);
    let (ptr, len) = addr.parts();
    // SAFETY: the matching address and length remain valid throughout bind.
    cvt_zero(unsafe { libc::bind(fd, ptr.cast(), len) })
}

pub(crate) fn listen(fd: RawFd, backlog: libc::c_int) -> io::Result<()> {
    // SAFETY: no pointers are passed; the kernel validates the descriptor.
    cvt_zero(unsafe { libc::listen(fd, backlog) })
}

fn set_socket_option_value<T: ?Sized>(
    fd: RawFd,
    level: libc::c_int,
    option: libc::c_int,
    value: &T,
) -> io::Result<()> {
    // SAFETY: `value` points to `size_of_val(value)` readable bytes and lives through
    // the synchronous call.  setsockopt never retains the pointer.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            std::ptr::from_ref(value).cast(),
            mem::size_of_val(value) as libc::socklen_t,
        )
    };
    cvt_zero(rc)
}

pub(crate) fn set_socket_i32(
    fd: RawFd,
    level: libc::c_int,
    option: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    set_socket_option_value(fd, level, option, &value)
}

pub(crate) fn get_socket_i32(
    fd: RawFd,
    level: libc::c_int,
    option: libc::c_int,
) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `value`/`len` are valid writable out-parameters for the
    // synchronous getsockopt call; the kernel never retains the pointers.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            option,
            &mut value as *mut libc::c_int as *mut libc::c_void,
            &mut len,
        )
    };
    cvt_zero(rc)?;
    Ok(value)
}

pub(crate) fn set_socket_u32(
    fd: RawFd,
    level: libc::c_int,
    option: libc::c_int,
    value: u32,
) -> io::Result<()> {
    set_socket_option_value(fd, level, option, &value)
}

pub(crate) fn set_receive_timeout(fd: RawFd, timeout: Duration) -> io::Result<()> {
    let timeval = libc::timeval {
        tv_sec: timeout.as_secs().min(i64::MAX as u64) as _,
        tv_usec: timeout.subsec_micros() as _,
    };
    set_socket_option_value(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &timeval)
}

/// Set a socket option represented by an arbitrary byte string (SO_BINDTODEVICE).
pub(crate) fn set_socket_option_bytes(
    fd: RawFd,
    level: libc::c_int,
    option: libc::c_int,
    value: &[u8],
) -> io::Result<()> {
    set_socket_option_value(fd, level, option, value)
}

pub(crate) fn bind_netlink(fd: RawFd) -> io::Result<()> {
    // sockaddr_nl contains libc-private padding on some targets, so initialize the
    // complete C POD value before setting its public family field.
    // SAFETY: all-zero is a valid base representation for sockaddr_nl.
    let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: `addr` is fully initialized and remains alive through bind.
    let rc = unsafe {
        libc::bind(
            fd,
            &addr as *const _ as *const libc::sockaddr,
            mem::size_of_val(&addr) as libc::socklen_t,
        )
    };
    cvt_zero(rc)
}

pub(crate) fn send(fd: RawFd, buf: &[u8], flags: libc::c_int) -> io::Result<usize> {
    loop {
        // SAFETY: `buf` is readable for `buf.len()` bytes and lives through send.
        let n = unsafe { libc::send(fd, buf.as_ptr() as *const libc::c_void, buf.len(), flags) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Only RECVERR is enabled on upstream sockets. Ignore unclassified errors
/// and incomplete quotes rather than guessing which datagram failed.
pub(crate) fn recv_error_queue(
    fd: RawFd,
    data: &mut [u8],
    remote: SocketAddr,
) -> io::Result<Option<usize>> {
    #[repr(C)]
    struct Control {
        header: libc::cmsghdr,
        error: libc::sock_extended_err,
        offender: libc::sockaddr_storage,
    }
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    // SAFETY: these C socket structures admit all-zero initialization.
    let (mut msg, mut dest, mut control): (libc::msghdr, libc::sockaddr_storage, Control) =
        unsafe { mem::zeroed() };
    msg.msg_name = std::ptr::from_mut(&mut dest).cast();
    msg.msg_namelen = mem::size_of_val(&dest) as _;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = std::ptr::from_mut(&mut control).cast();
    msg.msg_controllen = mem::size_of_val(&control) as _;
    loop {
        // SAFETY: the message pointers refer to live writable storage for the
        // full synchronous recvmsg call.
        let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT) };
        if n >= 0 {
            let h = control.header;
            let e = control.error;
            let required = mem::size_of::<libc::cmsghdr>() + mem::size_of_val(&e);
            let unreachable = matches!(
                (h.cmsg_level, h.cmsg_type, e.ee_origin, e.ee_type),
                (
                    libc::IPPROTO_IP,
                    libc::IP_RECVERR,
                    libc::SO_EE_ORIGIN_ICMP,
                    3
                ) | (
                    libc::IPPROTO_IPV6,
                    libc::IPV6_RECVERR,
                    libc::SO_EE_ORIGIN_ICMP6,
                    1
                )
            );
            let valid = unreachable
                && e.ee_errno as i32 != libc::EMSGSIZE
                && msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) == 0
                && h.cmsg_len >= required as _
                && read_sockaddr(&dest, msg.msg_namelen)
                    .is_some_and(|d| d.ip() == remote.ip() && d.port() == remote.port());
            return Ok(valid.then_some(n as usize));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

pub(crate) fn read_sockaddr(
    storage: &libc::sockaddr_storage,
    len: libc::socklen_t,
) -> Option<SocketAddr> {
    match storage.ss_family as libc::c_int {
        libc::AF_INET if len as usize >= mem::size_of::<libc::sockaddr_in>() => {
            // SAFETY: sockaddr_storage provides the required size/alignment and the
            // length check proves all sockaddr_in bytes were initialized.
            let addr = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
            Some(SocketAddr::from((
                std::net::Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()),
                u16::from_be(addr.sin_port),
            )))
        }
        libc::AF_INET6 if len as usize >= mem::size_of::<libc::sockaddr_in6>() => {
            // SAFETY: as above, for sockaddr_in6.
            let addr = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                std::net::Ipv6Addr::from(addr.sin6_addr.s6_addr),
                u16::from_be(addr.sin6_port),
                addr.sin6_flowinfo,
                addr.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

/// Per-datagram return path, independent of the reusable receive slot.
#[derive(Clone, Copy)]
pub(crate) struct UdpPeer {
    pub(crate) remote: SocketAddr,
    source: Source,
}

#[derive(Clone, Copy)]
enum Source {
    Bound,
    V4(libc::in_addr),
    V6(libc::in6_pktinfo),
}

// Linux aligns cmsghdr and its payload to a machine word. The only ancillary
// option enabled on a listening UDP socket is its family's packet info.
#[repr(C)]
#[derive(Clone, Copy)]
union Info {
    v4: libc::in_pktinfo,
    v6: libc::in6_pktinfo,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Control {
    header: libc::cmsghdr,
    info: Info,
}

const _: () = assert!(mem::offset_of!(Control, info) == mem::size_of::<libc::cmsghdr>());

impl Control {
    fn empty() -> Self {
        // SAFETY: all members are Linux integer fields or byte arrays.
        unsafe { mem::zeroed() }
    }

    fn attach(&mut self, msg: &mut libc::msghdr) {
        msg.msg_control = std::ptr::from_mut(self).cast();
        msg.msg_controllen = mem::size_of::<Self>() as _;
    }

    fn source(&self, msg: &libc::msghdr) -> Option<Source> {
        let h = &self.header;
        if msg.msg_flags & libc::MSG_CTRUNC != 0 || msg.msg_controllen < h.cmsg_len {
            return None;
        }
        #[allow(clippy::unnecessary_cast)] // musl uses socklen_t, glibc uses size_t.
        let len = h.cmsg_len as usize;
        let base = mem::size_of::<libc::cmsghdr>();
        match (h.cmsg_level, h.cmsg_type) {
            (libc::IPPROTO_IP, libc::IP_PKTINFO)
                if len == base + mem::size_of::<libc::in_pktinfo>() =>
            {
                // SAFETY: checked the IPv4 type and payload length above.
                let info = unsafe { self.info.v4 };
                Some(Source::V4(info.ipi_addr))
            }
            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO)
                if len == base + mem::size_of::<libc::in6_pktinfo>() =>
            {
                // SAFETY: checked the IPv6 type and payload length above.
                let mut info = unsafe { self.info.v6 };
                // Preserve scope for link-local addresses. Otherwise let policy
                // routing select the egress interface for the requested source.
                if !std::net::Ipv6Addr::from(info.ipi6_addr.s6_addr).is_unicast_link_local() {
                    info.ipi6_ifindex = 0;
                }
                Some(Source::V6(info))
            }
            _ => None,
        }
    }

    fn prepare(&mut self, msg: &mut libc::msghdr, source: Source) {
        let (level, kind, size) = match source {
            Source::Bound => {
                msg.msg_control = std::ptr::null_mut();
                msg.msg_controllen = 0;
                return;
            }
            Source::V4(addr) => {
                self.info.v4 = libc::in_pktinfo {
                    ipi_ifindex: 0,
                    ipi_spec_dst: addr,
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
                (
                    libc::IPPROTO_IP,
                    libc::IP_PKTINFO,
                    mem::size_of::<libc::in_pktinfo>(),
                )
            }
            Source::V6(info) => {
                self.info.v6 = info;
                (
                    libc::IPPROTO_IPV6,
                    libc::IPV6_PKTINFO,
                    mem::size_of::<libc::in6_pktinfo>(),
                )
            }
        };
        self.header.cmsg_level = level;
        self.header.cmsg_type = kind;
        // SAFETY: CMSG_LEN is a pure arithmetic helper on Linux.
        self.header.cmsg_len = unsafe { libc::CMSG_LEN(size as libc::c_uint) } as _;
        self.attach(msg);
        // SAFETY: CMSG_SPACE is a pure arithmetic helper on Linux.
        msg.msg_controllen = unsafe { libc::CMSG_SPACE(size as libc::c_uint) } as _;
    }
}

impl UdpPeer {
    pub(crate) fn send(self, fd: RawFd, payload: &[u8]) -> io::Result<usize> {
        // SAFETY: zero initializes valid empty Linux socket structures.
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        let mut name = InetAddr::from(self.remote);
        let mut iov = libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast(),
            iov_len: payload.len(),
        };
        (msg.msg_name, msg.msg_namelen) = name.parts();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        let mut control = Control::empty();
        control.prepare(&mut msg, self.source);
        loop {
            // SAFETY: all message pointers remain valid for this synchronous call.
            let n = unsafe { libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
}

/// Reusable storage for one `sendmmsg(2)` batch.
///
/// Payload pointers are installed and consumed inside `send`; they never escape a
/// safe method call.  The self-referential address/iovec pointers target fixed Vec
/// allocations whose lengths never change.
pub(crate) struct SendMmsgBatch {
    controls: Vec<Control>,
    names: Vec<InetAddr>,
    iovecs: Vec<libc::iovec>,
    messages: Vec<libc::mmsghdr>,
}

// SAFETY: every raw pointer stored permanently in this type points into one of its
// fixed, owned Vec allocations. Moving the Vec handles between threads does not move
// those allocations. Temporary payload pointers are replaced before every syscall
// and are never dereferenced after `send` returns.
unsafe impl Send for SendMmsgBatch {}

impl SendMmsgBatch {
    pub(crate) fn new(capacity: usize, wildcard: bool) -> Self {
        Self {
            controls: vec![Control::empty(); if wildcard { capacity } else { 0 }],
            names: vec![InetAddr::from(SocketAddr::from(([0; 4], 0))); capacity],
            iovecs: vec![
                libc::iovec {
                    iov_base: std::ptr::null_mut(),
                    iov_len: 0
                };
                capacity
            ],
            messages: empty_messages(capacity),
        }
    }

    pub(crate) fn capacity(&self) -> usize {
        self.messages.len()
    }

    /// Send every item yielded by `items` in one non-blocking syscall.
    pub(crate) fn send<'a, I>(&mut self, fd: RawFd, items: I) -> io::Result<usize>
    where
        I: IntoIterator<Item = (&'a [u8], UdpPeer)>,
    {
        let mut count = 0usize;
        let mut controls = self.controls.iter_mut();
        let mut slots = self.names.iter_mut().zip(&mut self.iovecs);
        for (payload, peer) in items {
            let Some((name, iov)) = slots.next() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "sendmmsg batch exceeds allocated capacity",
                ));
            };
            if let Some(control) = controls.next() {
                control.prepare(&mut self.messages[count].msg_hdr, peer.source);
            }
            *name = peer.remote.into();
            iov.iov_base = payload.as_ptr().cast_mut().cast();
            iov.iov_len = payload.len();
            let hdr = &mut self.messages[count].msg_hdr;
            (hdr.msg_name, hdr.msg_namelen) = name.parts();
            hdr.msg_iov = iov;
            hdr.msg_iovlen = 1 as _;
            self.messages[count].msg_len = 0;
            count += 1;
        }
        if count == 0 {
            return Ok(0);
        }

        self.flush(fd, count)
    }

    fn flush(&mut self, fd: RawFd, count: usize) -> io::Result<usize> {
        loop {
            // SAFETY: all `count` headers point to initialized, live address/iovec
            // storage; each iovec points to a payload borrowed for this method call.
            let sent = unsafe {
                libc::sendmmsg(
                    fd,
                    self.messages.as_mut_ptr(),
                    count as libc::c_uint,
                    libc::MSG_DONTWAIT as _,
                )
            };
            if sent >= 0 {
                return Ok(sent as usize);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

fn empty_messages(capacity: usize) -> Vec<libc::mmsghdr> {
    // SAFETY: zero initializes an empty Linux message with null pointers.
    vec![unsafe { mem::zeroed() }; capacity]
}

/// Shared `recvmmsg(2)` slot storage for connected and listening sockets.
#[derive(Debug)]
struct MmsgSlots {
    /// Own the uninitialised allocation referenced by the fixed iovecs.
    _buf: Vec<u8>,
    iovecs: Vec<libc::iovec>,
    messages: Vec<libc::mmsghdr>,
    received: usize,
}

// SAFETY: payloads and iovecs live in fixed allocations. For listening sockets
// UdpRecvBatch owns the address and control buffers for the same lifetime.
// Moving the batch between threads does not move any of these allocations.
unsafe impl Send for MmsgSlots {}

impl MmsgSlots {
    fn new(capacity: usize, slot_size: usize, mut wire: impl FnMut(&mut libc::mmsghdr)) -> Self {
        let capacity = capacity.max(1);
        let slot_size = slot_size.max(1);
        let bytes = capacity.strict_mul(slot_size);
        let mut buf = Vec::<u8>::with_capacity(bytes);
        let mut iovecs: Vec<_> = buf.spare_capacity_mut()[..bytes]
            .chunks_exact_mut(slot_size)
            .map(|slot| libc::iovec {
                iov_base: slot.as_mut_ptr().cast(),
                iov_len: slot.len(),
            })
            .collect();
        let mut messages = empty_messages(capacity);
        for (message, iov) in messages.iter_mut().zip(&mut iovecs) {
            message.msg_hdr.msg_iov = iov;
            message.msg_hdr.msg_iovlen = 1;
            wire(message);
        }
        Self {
            _buf: buf,
            iovecs,
            messages,
            received: 0,
        }
    }

    fn capacity(&self) -> usize {
        self.messages.len()
    }

    fn recv_with_flags(
        &mut self,
        fd: RawFd,
        flags: libc::c_int,
        limit: usize,
        mut prepare: impl FnMut(&mut libc::mmsghdr),
    ) -> io::Result<usize> {
        let count = limit.min(self.capacity());
        // Linux writes msg_len and msg_flags on success. Only the returned
        // slots need their address capacities restored for the next read.
        for m in &mut self.messages[..self.received] {
            prepare(m);
        }
        self.received = 0;
        loop {
            // SAFETY: `messages`/`iovecs` are initialised and point into the owned
            // buffer; recvmmsg writes only into those iovec regions and sets msg_len.
            let n = unsafe {
                libc::recvmmsg(
                    fd,
                    self.messages.as_mut_ptr(),
                    count as libc::c_uint,
                    flags as _, // glibc uses c_int, musl uses c_uint.
                    std::ptr::null_mut(),
                )
            };
            if n >= 0 {
                self.received = n as usize;
                return Ok(self.received);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    fn received(&self, index: usize) -> Option<&libc::mmsghdr> {
        self.messages[..self.received].get(index)
    }

    /// Only expose bytes initialized by the most recent successful receive.
    fn packet(&self, index: usize) -> Option<(*mut u8, usize)> {
        let msg = self.received(index)?;
        let iov = &self.iovecs[index];
        let len = msg.msg_len as usize;
        (msg.msg_hdr.msg_flags & libc::MSG_TRUNC == 0 && len <= iov.iov_len)
            .then_some((iov.iov_base.cast(), len))
    }

    fn message(&mut self, index: usize) -> Option<&mut [u8]> {
        let (ptr, len) = self.packet(index)?;
        // SAFETY: packet bounds the initialized region. The exclusive borrow
        // prevents another view or receive until the slice is released.
        Some(unsafe { std::slice::from_raw_parts_mut(ptr, len) })
    }

    fn payload(&self, index: usize) -> Option<&[u8]> {
        let (ptr, len) = self.packet(index)?;
        // SAFETY: packet bounds the initialized region and recv requires &mut self.
        Some(unsafe { std::slice::from_raw_parts(ptr, len) })
    }
}

/// Reusable storage for one `recvmmsg(2)` batch on a **connected** socket.
///
/// Drains up to `capacity` datagrams per syscall.  Each slot is `slot_size` bytes;
/// sized to the maximum DNS message it never truncates.  The backing allocation is
/// left uninitialised (no memset), so resident memory tracks only the bytes the
/// kernel actually writes — large slots stay cheap even when mostly unused.
#[derive(Debug)]
pub(crate) struct RecvMmsgBatch {
    slots: MmsgSlots,
}

impl RecvMmsgBatch {
    pub(crate) fn new(capacity: usize, slot_size: usize) -> Self {
        Self {
            // Connected socket: no source address and no control data are needed.
            slots: MmsgSlots::new(capacity, slot_size, |_| {}),
        }
    }

    /// Receive up to `capacity` datagrams in one non-blocking syscall. Returns
    /// the number received; bytes for message `i` are obtained via
    /// [`Self::message`]/[`Self::payload`].
    pub(crate) fn recv(&mut self, fd: RawFd) -> io::Result<usize> {
        self.recv_with_flags(fd, libc::MSG_DONTWAIT, self.slots.capacity())
    }

    /// Receive up to `limit` datagrams (capped by capacity) using `flags` (for example
    /// `MSG_WAITFORONE` for a blocking netlink batch). Returns the number
    /// received.
    pub(crate) fn recv_with_flags(
        &mut self,
        fd: RawFd,
        flags: libc::c_int,
        limit: usize,
    ) -> io::Result<usize> {
        self.slots.recv_with_flags(fd, flags, limit, |_| {})
    }

    /// The received bytes of message `index` (`index < count` from the last `recv`).
    /// Returns `None` if the datagram was truncated to the slot size (oversized).
    pub(crate) fn message(&mut self, index: usize) -> Option<&mut [u8]> {
        self.slots.message(index)
    }

    /// Shared view of a received datagram, used by netlink's zero-copy parser.
    pub(crate) fn payload(&self, index: usize) -> Option<&[u8]> {
        self.slots.payload(index)
    }
}

/// Reusable storage for one `recvmmsg(2)` batch on an **unconnected** (listening)
/// socket: each slot also captures the sender's address.
///
/// Like `RecvMmsgBatch`, the payload backing store is one uninitialised
/// allocation so resident memory tracks only bytes the kernel actually wrote.
pub(crate) struct UdpRecvBatch {
    slots: MmsgSlots,
    controls: Vec<Control>,
    names: Vec<libc::sockaddr_storage>,
}

impl UdpRecvBatch {
    pub(crate) fn new(capacity: usize, slot_size: usize, wildcard: bool) -> Self {
        let capacity = capacity.max(1);
        // SAFETY: an all-zero sockaddr_storage is a valid starting state before wiring.
        let mut names = (0..capacity)
            .map(|_| unsafe { mem::zeroed::<libc::sockaddr_storage>() })
            .collect::<Vec<_>>();
        let mut controls = vec![Control::empty(); if wildcard { capacity } else { 0 }];
        let mut addresses = names.iter_mut();
        let mut ancillary = controls.iter_mut();
        let slots = MmsgSlots::new(capacity, slot_size, |message| {
            if let Some(control) = ancillary.next() {
                control.attach(&mut message.msg_hdr);
            }
            if let Some(addr) = addresses.next() {
                message.msg_hdr.msg_name = std::ptr::from_mut(addr).cast();
            }
            message.msg_hdr.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as _;
        });
        Self {
            slots,
            names,
            controls,
        }
    }

    pub(crate) fn capacity(&self) -> usize {
        self.slots.capacity()
    }

    /// Receive up to `capacity` datagrams in one non-blocking syscall. Returns the
    /// number received; per-message data is obtained via [`Self::payload`],
    /// [`Self::peer`]. Surfaces `WouldBlock` (EAGAIN) so a
    /// `tokio::io::try_io` caller can wait for readability.
    pub(crate) fn recv(&mut self, fd: RawFd) -> io::Result<usize> {
        self.slots.recv_with_flags(
            fd,
            libc::MSG_DONTWAIT as _,
            self.capacity(),
            move |message| {
                if !message.msg_hdr.msg_control.is_null() {
                    message.msg_hdr.msg_controllen = mem::size_of::<Control>() as _;
                }
                message.msg_hdr.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as _;
            },
        )
    }

    /// The received bytes of message `index` (`index < count` from the last `recv`).
    /// Returns `None` if the datagram was truncated to the slot size (oversized).
    pub(crate) fn payload(&self, index: usize) -> Option<&[u8]> {
        self.slots.payload(index)
    }

    /// Never fall back to a route-selected source if packet info is missing.
    pub(crate) fn peer(&self, index: usize) -> Option<UdpPeer> {
        let header = &self.slots.received(index)?.msg_hdr;
        let remote = read_sockaddr(self.names.get(index)?, header.msg_namelen)?;
        let source = match self.controls.get(index) {
            Some(control) => control.source(header)?,
            None => Source::Bound,
        };
        Some(UdpPeer { remote, source })
    }
}

/// Enumerate host interface names while guaranteeing `freeifaddrs` on every exit.
pub(crate) fn interface_names() -> io::Result<Vec<String>> {
    struct IfAddrs(*mut libc::ifaddrs);
    impl Drop for IfAddrs {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the pointer came from a successful getifaddrs call and is
                // released exactly once by this owner.
                unsafe { libc::freeifaddrs(self.0) };
            }
        }
    }

    let mut head = std::ptr::null_mut();
    // SAFETY: `head` is a valid writable out-pointer.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let list = IfAddrs(head);
    let mut seen = HashSet::new();
    let mut names = Vec::new();
    let mut cursor = list.0;
    while !cursor.is_null() {
        // SAFETY: getifaddrs returns a valid linked list through the owning head;
        // the list remains alive until `list` drops after this loop.
        let item = unsafe { &*cursor };
        if !item.ifa_name.is_null() {
            // SAFETY: libc guarantees that ifa_name is a NUL-terminated string for
            // every live entry in the getifaddrs list.
            let name = unsafe { CStr::from_ptr(item.ifa_name) }
                .to_string_lossy()
                .into_owned();
            if seen.insert(name.clone()) {
                names.push(name);
            }
        }
        cursor = item.ifa_next;
    }
    Ok(names)
}

pub(crate) fn interface_cstring(name: &str) -> io::Result<CString> {
    CString::new(name).map_err(|_| io::Error::other("interface name contains null byte"))
}

fn cvt_zero(rc: libc::c_int) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Only expose reads so callers cannot replace the registered descriptor.
pub(crate) struct WatchFd(tokio::io::unix::AsyncFd<inotify::Inotify>);

impl WatchFd {
    pub(crate) fn new(fd: inotify::Inotify) -> anyhow::Result<Self> {
        // SAFETY: Inotify owns a stable, open descriptor. WatchFd keeps it
        // inside AsyncFd until deregistration and never swaps or closes it.
        Ok(Self(unsafe {
            tokio::io::unix::AsyncFd::register_with_interest(fd, tokio::io::Interest::READABLE)?
        }))
    }

    pub(crate) fn try_read<'a>(
        &mut self,
        buf: &'a mut [u8],
    ) -> std::io::Result<inotify::Events<'a>> {
        self.0.get_mut().read_events(buf)
    }

    pub(crate) async fn read<'a>(
        &mut self,
        buf: &'a mut [u8],
    ) -> std::io::Result<Option<inotify::Events<'a>>> {
        let mut ready = self.0.readable_mut().await?;
        match ready.get_inner_mut().read_events(buf) {
            Ok(events) => Ok(Some(events)),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                ready.clear_ready();
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }
}
