#![allow(non_camel_case_types, dead_code)]

use std::ffi::c_void;
use std::io;
use std::mem::size_of;

use crate::platform::sys::{last_os_error, syscall, timespec};

// Unified Linux syscall numbers across aarch64, x86_64, and riscv64.
pub const SYS_IO_URING_SETUP: i64 = 425;
pub const SYS_IO_URING_ENTER: i64 = 426;
pub const SYS_IO_URING_REGISTER: i64 = 427;

pub const IORING_SETUP_CQSIZE: u32 = 1 << 3;
pub const IORING_SETUP_CLAMP: u32 = 1 << 4;
pub const IORING_SETUP_SUBMIT_ALL: u32 = 1 << 7;
pub const IORING_SETUP_COOP_TASKRUN: u32 = 1 << 8;
pub const IORING_SETUP_SINGLE_ISSUER: u32 = 1 << 12;
pub const IORING_SETUP_DEFER_TASKRUN: u32 = 1 << 13;

pub const IORING_OP_NOP: u8 = 0;
pub const IORING_OP_POLL_ADD: u8 = 6;
pub const IORING_OP_ACCEPT: u8 = 13;
pub const IORING_OP_ASYNC_CANCEL: u8 = 14;
pub const IORING_OP_CLOSE: u8 = 19;
pub const IORING_OP_READ: u8 = 22;
pub const IORING_OP_SEND: u8 = 26;
pub const IORING_OP_RECV: u8 = 27;
pub const IORING_OP_SHUTDOWN: u8 = 34;
pub const IORING_OP_MSG_RING: u8 = 40;
pub const IORING_OP_SEND_ZC: u8 = 47;

pub const IOSQE_FIXED_FILE: u8 = 1 << 0;
pub const IOSQE_BUFFER_SELECT: u8 = 1 << 5;

pub const IORING_ACCEPT_MULTISHOT: u16 = 1 << 0;
pub const IORING_RECV_MULTISHOT: u16 = 1 << 1;

pub const IORING_MSG_DATA: u64 = 0;

pub const IORING_CQE_F_BUFFER: u32 = 1 << 0;
pub const IORING_CQE_F_MORE: u32 = 1 << 1;
pub const IORING_CQE_F_SOCK_NONEMPTY: u32 = 1 << 2;
pub const IORING_CQE_F_NOTIF: u32 = 1 << 3;
pub const IORING_CQE_BUFFER_SHIFT: u32 = 16;

pub const IORING_OFF_SQ_RING: i64 = 0;
pub const IORING_OFF_CQ_RING: i64 = 0x0800_0000;
pub const IORING_OFF_SQES: i64 = 0x1000_0000;

pub const IORING_ENTER_GETEVENTS: u32 = 1 << 0;
pub const IORING_ENTER_EXT_ARG: u32 = 1 << 3;

pub const IORING_FEAT_SINGLE_MMAP: u32 = 1 << 0;
pub const IORING_FEAT_EXT_ARG: u32 = 1 << 8;

pub const IORING_REGISTER_FILES: u32 = 2;
pub const IORING_UNREGISTER_FILES: u32 = 3;
pub const IORING_REGISTER_FILES_UPDATE: u32 = 6;
pub const IORING_REGISTER_PBUF_RING: u32 = 22;
pub const IORING_UNREGISTER_PBUF_RING: u32 = 23;

pub const IORING_ASYNC_CANCEL_ALL: u32 = 1 << 0;
pub const IORING_ASYNC_CANCEL_FD: u32 = 1 << 1;
pub const IORING_ASYNC_CANCEL_FD_FIXED: u32 = 1 << 3;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct io_sqring_offsets {
    pub head: u32,
    pub tail: u32,
    pub ring_mask: u32,
    pub ring_entries: u32,
    pub flags: u32,
    pub dropped: u32,
    pub array: u32,
    pub resv1: u32,
    pub user_addr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct io_cqring_offsets {
    pub head: u32,
    pub tail: u32,
    pub ring_mask: u32,
    pub ring_entries: u32,
    pub overflow: u32,
    pub cqes: u32,
    pub flags: u32,
    pub resv1: u32,
    pub user_addr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct io_uring_params {
    pub sq_entries: u32,
    pub cq_entries: u32,
    pub flags: u32,
    pub sq_thread_cpu: u32,
    pub sq_thread_idle: u32,
    pub features: u32,
    pub wq_fd: u32,
    pub resv: [u32; 3],
    pub sq_off: io_sqring_offsets,
    pub cq_off: io_cqring_offsets,
}

/// 64-byte Submission Queue Entry matching Linux UAPI `struct io_uring_sqe`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct io_uring_sqe {
    pub opcode: u8,
    pub flags: u8,
    pub ioprio: u16,
    pub fd: i32,
    pub off: u64,
    pub addr: u64,
    pub len: u32,
    pub op_flags: u32,
    pub user_data: u64,
    pub buf_group: u16,
    pub personality: u16,
    pub splice_fd_in: i32,
    pub addr3: u64,
    pub pad2: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct io_uring_cqe {
    pub user_data: u64,
    pub res: i32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct io_uring_buf {
    pub addr: u64,
    pub len: u32,
    pub bid: u16,
    pub resv: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct io_uring_buf_reg {
    pub ring_addr: u64,
    pub ring_entries: u32,
    pub bgid: u16,
    pub flags: u16,
    pub resv: [u64; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct io_uring_files_update {
    pub offset: u32,
    pub resv: u32,
    pub fds: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct io_uring_getevents_arg {
    pub sigmask: u64,
    pub sigmask_sz: u32,
    pub min_wait_usec: u32,
    pub ts: u64,
}

const _: () = assert!(size_of::<io_uring_sqe>() == 64);
const _: () = assert!(size_of::<io_uring_cqe>() == 16);
const _: () = assert!(size_of::<io_uring_params>() == 120);
const _: () = assert!(size_of::<io_uring_buf>() == 16);
const _: () = assert!(size_of::<io_uring_buf_reg>() == 40);
const _: () = assert!(size_of::<io_uring_files_update>() == 16);
const _: () = assert!(size_of::<io_uring_getevents_arg>() == 24);

pub fn io_uring_setup(entries: u32, params: &mut io_uring_params) -> io::Result<i32> {
    // SAFETY: `params` is a valid mutable `io_uring_params`.
    let rc = unsafe {
        syscall(
            SYS_IO_URING_SETUP,
            entries as usize,
            params as *mut io_uring_params,
        )
    };
    if rc < 0 {
        Err(last_os_error())
    } else {
        Ok(rc as i32)
    }
}

pub fn io_uring_enter_ext(
    ring_fd: i32,
    to_submit: u32,
    min_complete: u32,
    flags: u32,
    timeout: Option<&timespec>,
) -> io::Result<u32> {
    let (arg_ptr, arg_sz, enter_flags) = if let Some(ts) = timeout {
        let arg = io_uring_getevents_arg {
            sigmask: 0,
            sigmask_sz: 0,
            min_wait_usec: 0,
            ts: (ts as *const timespec) as u64,
        };
        // Keep `arg` alive across the syscall below.
        let rc = unsafe {
            syscall(
                SYS_IO_URING_ENTER,
                ring_fd as usize,
                to_submit as usize,
                min_complete as usize,
                (flags | IORING_ENTER_EXT_ARG) as usize,
                &arg as *const io_uring_getevents_arg,
                size_of::<io_uring_getevents_arg>(),
            )
        };
        return if rc < 0 {
            Err(last_os_error())
        } else {
            Ok(rc as u32)
        };
    } else {
        (std::ptr::null::<c_void>(), 0usize, flags)
    };

    // SAFETY: valid ring_fd and null sigmask pointer.
    let rc = unsafe {
        syscall(
            SYS_IO_URING_ENTER,
            ring_fd as usize,
            to_submit as usize,
            min_complete as usize,
            enter_flags as usize,
            arg_ptr,
            arg_sz,
        )
    };
    if rc < 0 {
        Err(last_os_error())
    } else {
        Ok(rc as u32)
    }
}

/// # Safety
/// `arg` must point to a valid structure matching `opcode` for `nr_args` entries.
pub unsafe fn io_uring_register(
    ring_fd: i32,
    opcode: u32,
    arg: *const c_void,
    nr_args: u32,
) -> io::Result<()> {
    // SAFETY: caller guarantees `arg` matches `opcode` ABI.
    let rc = unsafe {
        syscall(
            SYS_IO_URING_REGISTER,
            ring_fd as usize,
            opcode as usize,
            arg,
            nr_args as usize,
        )
    };
    if rc < 0 {
        Err(last_os_error())
    } else {
        Ok(())
    }
}
