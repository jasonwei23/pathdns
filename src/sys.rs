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

/// Build a `libc::sockaddr_in` from a Rust `SocketAddrV4`. Shared by every call
/// site that needs to hand an IPv4 address to a libc socket call.
fn sockaddr_in_from(addr: std::net::SocketAddrV4) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: addr.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(addr.ip().octets()),
        },
        sin_zero: [0; 8],
    }
}

/// Build a `libc::sockaddr_in6` from a Rust `SocketAddrV6`. Shared by every call
/// site that needs to hand an IPv6 address to a libc socket call.
fn sockaddr_in6_from(addr: std::net::SocketAddrV6) -> libc::sockaddr_in6 {
    libc::sockaddr_in6 {
        sin6_family: libc::AF_INET6 as libc::sa_family_t,
        sin6_port: addr.port().to_be(),
        sin6_flowinfo: addr.flowinfo(),
        sin6_addr: libc::in6_addr {
            s6_addr: addr.ip().octets(),
        },
        sin6_scope_id: addr.scope_id(),
    }
}

/// Bind an INET/INET6 socket to a Rust `SocketAddr`.
pub(crate) fn bind_inet(fd: RawFd, addr: SocketAddr) -> io::Result<()> {
    let rc = match addr {
        SocketAddr::V4(addr) => {
            let raw = sockaddr_in_from(addr);
            // SAFETY: `raw` is a fully initialized sockaddr_in and remains alive
            // for the duration of this synchronous syscall.
            unsafe {
                libc::bind(
                    fd,
                    &raw as *const _ as *const libc::sockaddr,
                    mem::size_of_val(&raw) as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(addr) => {
            let raw = sockaddr_in6_from(addr);
            // SAFETY: `raw` is a fully initialized sockaddr_in6 and remains alive
            // for the duration of this synchronous syscall.
            unsafe {
                libc::bind(
                    fd,
                    &raw as *const _ as *const libc::sockaddr,
                    mem::size_of_val(&raw) as libc::socklen_t,
                )
            }
        }
    };
    cvt_zero(rc)
}

pub(crate) fn listen(fd: RawFd, backlog: libc::c_int) -> io::Result<()> {
    // SAFETY: no pointers are passed; the kernel validates the descriptor.
    cvt_zero(unsafe { libc::listen(fd, backlog) })
}

fn set_socket_option_value<T>(
    fd: RawFd,
    level: libc::c_int,
    option: libc::c_int,
    value: &T,
) -> io::Result<()> {
    // SAFETY: `value` points to `size_of::<T>()` readable bytes and lives through
    // the synchronous call.  setsockopt never retains the pointer.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            value as *const T as *const libc::c_void,
            mem::size_of::<T>() as libc::socklen_t,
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
    // SAFETY: the slice is readable for exactly `value.len()` bytes and is retained
    // by this stack frame until setsockopt returns.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            value.as_ptr() as *const libc::c_void,
            value.len() as libc::socklen_t,
        )
    };
    cvt_zero(rc)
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

/// Pop one entry from a socket's Linux error queue.
pub(crate) fn recv_error_queue(
    fd: RawFd,
    data: &mut [u8],
    control: &mut [u8],
) -> io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    // SAFETY: a zeroed msghdr is valid before its explicitly initialized pointer
    // and length fields are filled below.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = control.len() as _;
    loop {
        // SAFETY: the iovec/control pointers refer to live mutable slices for the
        // full synchronous recvmsg call.
        let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT) };
        if n >= 0 {
            return Ok(n as usize);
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
        let (mut name, mut msg): (libc::sockaddr_storage, libc::msghdr) = unsafe { mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast(),
            iov_len: payload.len(),
        };
        msg.msg_namelen = write_sockaddr(self.remote, &mut name);
        msg.msg_name = std::ptr::from_mut(&mut name).cast();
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
    names: Vec<libc::sockaddr_storage>,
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
        // SAFETY: these Linux C message/address structures permit all-zero values.
        let mut names = (0..capacity)
            .map(|_| unsafe { mem::zeroed::<libc::sockaddr_storage>() })
            .collect::<Vec<_>>();
        // SAFETY: an all-zero iovec denotes an empty buffer.
        let mut iovecs = vec![unsafe { mem::zeroed::<libc::iovec>() }; capacity];
        // SAFETY: an all-zero mmsghdr is valid before its fields are wired below.
        let mut messages = vec![unsafe { mem::zeroed::<libc::mmsghdr>() }; capacity];

        for index in 0..capacity {
            messages[index].msg_hdr.msg_name = &mut names[index] as *mut _ as *mut libc::c_void;
            messages[index].msg_hdr.msg_iov = &mut iovecs[index];
            messages[index].msg_hdr.msg_iovlen = 1 as _;
        }
        Self {
            controls: vec![Control::empty(); if wildcard { capacity } else { 0 }],
            names,
            iovecs,
            messages,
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
        for (payload, peer) in items {
            if count == self.capacity() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "sendmmsg batch exceeds allocated capacity",
                ));
            }
            if let Some(control) = self.controls.get_mut(count) {
                control.prepare(&mut self.messages[count].msg_hdr, peer.source);
            }
            let addr_len = write_sockaddr(peer.remote, &mut self.names[count]);
            self.iovecs[count].iov_base = payload.as_ptr() as *mut libc::c_void;
            self.iovecs[count].iov_len = payload.len();
            let hdr = &mut self.messages[count].msg_hdr;
            hdr.msg_name = std::ptr::from_mut(&mut self.names[count]).cast();
            hdr.msg_namelen = addr_len;
            hdr.msg_iov = std::ptr::from_mut(&mut self.iovecs[count]);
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

fn write_sockaddr(peer: SocketAddr, storage: &mut libc::sockaddr_storage) -> libc::socklen_t {
    // Zero unused bytes as required by strict libc/kernel implementations.
    // SAFETY: `storage` is a valid initialized object and is exclusively borrowed.
    unsafe { std::ptr::write_bytes(storage, 0, 1) };
    match peer {
        SocketAddr::V4(addr) => {
            let raw = sockaddr_in_from(addr);
            // SAFETY: sockaddr_storage is large/aligned enough for sockaddr_in and
            // is exclusively borrowed for this write.
            unsafe { (storage as *mut _ as *mut libc::sockaddr_in).write(raw) };
            mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
        }
        SocketAddr::V6(addr) => {
            let raw = sockaddr_in6_from(addr);
            // SAFETY: sockaddr_storage is large/aligned enough for sockaddr_in6 and
            // is exclusively borrowed for this write.
            unsafe { (storage as *mut _ as *mut libc::sockaddr_in6).write(raw) };
            mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
        }
    }
}

/// Shared `recvmmsg(2)` slot storage for connected and listening sockets.
#[derive(Debug)]
struct MmsgSlots {
    /// Backing storage: `capacity * slot_size` bytes of uninitialised capacity.
    /// `len` stays 0; the region is accessed only through the raw pointers below,
    /// and only the bytes the kernel reported as written are ever read.
    buf: Vec<u8>,
    slot_size: usize,
    /// One iovec per slot, pointed at by `messages[i].msg_hdr.msg_iov`. Written once
    /// in `new`; kept alive (never re-read in Rust) so those kernel pointers stay valid.
    #[allow(dead_code)]
    iovecs: Vec<libc::iovec>,
    messages: Vec<libc::mmsghdr>,
    received: usize,
}

// SAFETY: every raw pointer stored permanently points into one of this type's own
// fixed Vec allocations (never reallocated). Moving the handles between threads does
// not move those heap allocations, so the pointers remain valid.
unsafe impl Send for MmsgSlots {}

impl MmsgSlots {
    fn new(
        capacity: usize,
        slot_size: usize,
        mut wire: impl FnMut(usize, &mut libc::mmsghdr),
    ) -> Self {
        let capacity = capacity.max(1);
        let slot_size = slot_size.max(1);
        let mut buf: Vec<u8> = Vec::with_capacity(capacity * slot_size);
        let base = buf.as_mut_ptr();
        // SAFETY: an all-zero iovec is a valid starting state before wiring.
        let mut iovecs = vec![unsafe { mem::zeroed::<libc::iovec>() }; capacity];
        // SAFETY: an all-zero mmsghdr is valid before its fields are wired below.
        let mut messages = vec![unsafe { mem::zeroed::<libc::mmsghdr>() }; capacity];
        for i in 0..capacity {
            // SAFETY: `base + i*slot_size` stays within the single `capacity*slot_size`
            // allocation reserved above.
            iovecs[i].iov_base = unsafe { base.add(i * slot_size) } as *mut libc::c_void;
            iovecs[i].iov_len = slot_size;
            messages[i].msg_hdr.msg_iov = &mut iovecs[i];
            messages[i].msg_hdr.msg_iovlen = 1 as _;
            wire(i, &mut messages[i]);
        }
        Self {
            buf,
            slot_size,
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

    /// The received bytes of message `index` (`index < count` from the last `recv`).
    /// Returns `None` if the datagram was truncated to the slot size (oversized).
    fn message(&mut self, index: usize) -> Option<&mut [u8]> {
        let message = self.messages.get(index)?;
        let flags = message.msg_hdr.msg_flags;
        if flags & libc::MSG_TRUNC != 0 {
            return None;
        }
        let len = message.msg_len as usize;
        if len > self.slot_size {
            return None;
        }
        let offset = index * self.slot_size;
        // SAFETY: the kernel wrote exactly `len` (<= slot_size) bytes at base+offset,
        // and slots do not overlap, so this is a unique, initialised view.
        Some(unsafe { std::slice::from_raw_parts_mut(self.buf.as_mut_ptr().add(offset), len) })
    }

    /// Shared view of a received datagram, used by netlink's zero-copy parser.
    fn payload(&self, index: usize) -> Option<&[u8]> {
        let message = self.messages.get(index)?;
        let flags = message.msg_hdr.msg_flags;
        if flags & libc::MSG_TRUNC != 0 {
            return None;
        }
        let len = message.msg_len as usize;
        if len > self.slot_size {
            return None;
        }
        let offset = index * self.slot_size;
        // SAFETY: the kernel wrote exactly `len` (<= slot_size) bytes at base+offset,
        // and slots do not overlap.
        Some(unsafe { std::slice::from_raw_parts(self.buf.as_ptr().add(offset), len) })
    }

    fn header(&self, index: usize) -> Option<&libc::msghdr> {
        self.messages.get(index).map(|message| &message.msg_hdr)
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
            slots: MmsgSlots::new(capacity, slot_size, |_, _| {}),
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
        let slots = MmsgSlots::new(capacity, slot_size, |i, message| {
            if let Some(control) = controls.get_mut(i) {
                control.attach(&mut message.msg_hdr);
            }
            message.msg_hdr.msg_name = &mut names[i] as *mut _ as *mut libc::c_void;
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
        let header = self.slots.header(index)?;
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
