//! Sandboxed Windows file opener for Kitty graphics named sources.
//!
//! Enforces strict drive-rooted absolute paths (`C:\...`), local fixed/RAM-disk volume checks
//! (`GetDriveTypeW`), and left-to-right handle-relative `NtCreateFile` traversal with
//! `FILE_OPEN_REPARSE_POINT` + a check of every component that it is no link, so NTFS junctions,
//! symlinks, UNC shares, mapped network drives, and named pipes are refused without TOCTOU races.
//!
//! A link is a reparse point whose tag has the name-surrogate bit, which is how `std` tells one
//! (`FileType::is_dir` and `is_file` are false for it). Others are ordinary files and directories that some
//! part of Windows keeps in its own way: OneDrive's, or deduplicated ones.
//!
//! Listed in `.cargo/windows-only` so Linux mutation shards skip it and Windows CI mutates it.

#![cfg(windows)]

use std::fs::File;
use std::mem::size_of;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
    NtCreateFile,
};
use windows_sys::Win32::Foundation::{
    HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, OBJECT_ATTRIBUTE_FLAGS, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_REPARSE_POINT, FILE_GENERIC_READ,
    FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
    FILE_TYPE_DISK, GetDriveTypeW, GetFileInformationByHandle, GetFileType, GetFinalPathNameByHandleW, SYNCHRONIZE,
    VOLUME_NAME_DOS,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::WindowsProgramming::{DRIVE_FIXED, DRIVE_RAMDISK};

use super::rules;

const LONGEST_PATH: usize = 32_768;
const FINAL_PATH: u32 = FILE_NAME_NORMALIZED;
const _: () = assert!(VOLUME_NAME_DOS == 0);

const DIR_ACCESS: FILE_ACCESS_RIGHTS = FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
const DIR_OPTIONS: u32 = FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT;
const LEAF_OPTIONS: u32 = FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT;
/// Opens a file through a reparse point of its own, as reading its contents takes.
const CONTENTS_OPTIONS: u32 = FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT;
/// Fails at a reparse point on the way to what is opened.
const LEAF_ATTRIBUTES: OBJECT_ATTRIBUTE_FLAGS = OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE;

fn drive_type_allowed(drive_type: u32) -> bool {
    drive_type == DRIVE_FIXED || drive_type == DRIVE_RAMDISK
}

fn is_local_drive(drive: u8) -> bool {
    let root = [u16::from(drive), u16::from(b':'), u16::from(b'\\'), 0u16];
    // SAFETY: `root` is a NUL-terminated UTF-16 drive root path (`"X:\\\0"`).
    drive_type_allowed(unsafe { GetDriveTypeW(root.as_ptr()) })
}

fn nt_status_ok(status: NTSTATUS) -> bool {
    status >= 0
}

/// Opens `wide`, which is relative to the directory `root` unless that is null.
fn nt_open(
    root: HANDLE,
    wide: &[u16],
    desired_access: FILE_ACCESS_RIGHTS,
    create_options: u32,
    attributes: OBJECT_ATTRIBUTE_FLAGS,
) -> Option<File> {
    let byte_len = u16::try_from(wide.len().checked_mul(2)?).ok()?;
    let name = UNICODE_STRING { Length: byte_len, MaximumLength: byte_len, Buffer: wide.as_ptr().cast_mut() };
    let attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: root,
        ObjectName: &raw const name,
        Attributes: attributes,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    // SAFETY: `IO_STATUS_BLOCK` is a plain-old-data Win32 out-parameter struct.
    let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: `attrs`, `name`, `wide`, `handle`, and `iosb` are live for the duration of `NtCreateFile`;
    // `root` is either null (for `\??\X:\`) or an open directory handle held by the caller.
    let status = unsafe {
        NtCreateFile(
            &raw mut handle,
            desired_access,
            &raw const attrs,
            &raw mut iosb,
            std::ptr::null(),
            0,
            SHARE_ALL,
            FILE_OPEN,
            create_options,
            std::ptr::null(),
            0,
        )
    };
    if !nt_status_ok(status) {
        return None;
    }
    let raw = std::ptr::NonNull::new(handle)?;
    // SAFETY: `NtCreateFile` returned `STATUS_SUCCESS` (`>= 0`) with a freshly opened non-null handle.
    Some(unsafe { File::from_raw_handle(raw.as_ptr() as _) })
}

/// Whether what was opened is, by its normalized path, on a local drive: not necessarily the one it was asked
/// for on, as `subst X: C:\work` makes `X:\a.png` `C:\work\a.png`.
fn opened_on_a_local_drive(opened: &[u8]) -> bool {
    !rules::refused_once_opened(opened) && is_local_drive(opened[0])
}

/// Whether `file` is a directory and no link to one.
fn is_directory(file: &File) -> bool {
    file.metadata().is_ok_and(|meta| meta.is_dir())
}

/// What tells the file `file` is open on from every other: its volume and its index there.
fn file_id(file: &File) -> Option<(u32, u32, u32)> {
    // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain-old-data Win32 out-parameter struct.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `file` is open and `info` is a valid out-pointer.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &raw mut info) } == 0 {
        return None;
    }
    Some((info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow))
}

/// Whether a file with these attributes has a reparse point.
fn has_reparse_point(attributes: u32) -> bool {
    attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// `contents`, if it is open on the same file as `leaf`.
fn if_same_file(contents: File, leaf: &File) -> Option<File> {
    (file_id(&contents)? == file_id(leaf)?).then_some(contents)
}

/// Opens the directories that lead to the last of `components`, one in the other from `parent` on, as far as
/// they may be opened. Returns the last one opened and the components that are left from there, or `None` if
/// one is a link or no directory.
fn open_directories<'a>(mut parent: File, components: &'a [&'a str]) -> Option<(File, &'a [&'a str])> {
    let (_, directories) = components.split_last()?;
    let mut rest = components;
    for directory in directories {
        let wide: Vec<u16> = directory.encode_utf16().collect();
        let root = parent.as_raw_handle() as HANDLE;
        let Some(next) = nt_open(root, &wide, DIR_ACCESS, DIR_OPTIONS, OBJ_CASE_INSENSITIVE) else {
            break;
        };
        if !is_directory(&next) {
            return None;
        }
        parent = next;
        rest = &rest[1..];
    }
    Some((parent, rest))
}

/// Opens `path` read-only on Windows using handle-relative `NtCreateFile` traversal after verifying
/// an explicit local fixed/RAM-disk drive root, no link along any hop, and a post-open normalized
/// DOS disk path.
pub fn open_file(path: &[u8]) -> Option<File> {
    let text = std::str::from_utf8(path).ok()?;
    let (drive, components) = rules::split_windows_drive_path(text)?;
    if !is_local_drive(drive) {
        return None;
    }

    let root_wide = [
        u16::from(b'\\'),
        u16::from(b'?'),
        u16::from(b'?'),
        u16::from(b'\\'),
        u16::from(drive),
        u16::from(b':'),
        u16::from(b'\\'),
    ];
    let drive_root = nt_open(std::ptr::null_mut(), &root_wide, DIR_ACCESS, DIR_OPTIONS, OBJ_CASE_INSENSITIVE)?;
    if !is_directory(&drive_root) {
        return None;
    }
    let (parent, rest) = open_directories(drive_root, &components)?;

    // Windows lets a user through a directory that they may not open, on the way to a file that they may.
    // From the first such directory on the path is opened in one go, which fails at any link on it.
    let wide: Vec<u16> = rest.join("\\").encode_utf16().collect();
    let root = parent.as_raw_handle() as HANDLE;
    let leaf = nt_open(root, &wide, FILE_GENERIC_READ, LEAF_OPTIONS, LEAF_ATTRIBUTES)?;
    let meta = leaf.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let file = if has_reparse_point(meta.file_attributes()) {
        // Its contents are had only through its reparse point. Opened so, a link put in its place meanwhile
        // would be followed, but to another file.
        if_same_file(nt_open(root, &wide, FILE_GENERIC_READ, CONTENTS_OPTIONS, OBJ_CASE_INSENSITIVE)?, &leaf)?
    } else {
        leaf
    };
    let handle = file.as_raw_handle() as HANDLE;
    // SAFETY: `handle` belongs to `file` which stays open for this call.
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
        return None;
    }
    let opened = final_path(handle)?;
    opened_on_a_local_drive(opened.as_bytes()).then_some(file)
}

fn valid_final_path_len(written: u32) -> Option<usize> {
    let len = usize::try_from(written).ok()?;
    (1..LONGEST_PATH).contains(&len).then_some(len)
}

fn final_path(handle: HANDLE) -> Option<String> {
    let mut wide = vec![0u16; LONGEST_PATH];
    // SAFETY: `wide` holds `LONGEST_PATH` UTF-16 code units and `handle` is an open file handle.
    let written = unsafe { GetFinalPathNameByHandleW(handle, wide.as_mut_ptr(), LONGEST_PATH as u32, FINAL_PATH) };
    let len = valid_final_path_len(written)?;
    let path = String::from_utf16(wide.get(..len)?).ok()?;
    Some(match path.strip_prefix(r"\\?\UNC\") {
        Some(share) => format!(r"\\{share}"),
        None => path.strip_prefix(r"\\?\").unwrap_or(&path).to_owned(),
    })
}

/// Shared memory image sources are unsupported on Windows.
pub fn shared_memory(
    _name: &[u8],
    _range: impl FnOnce(u64) -> Result<std::ops::Range<u64>, super::Refused>,
) -> Result<Vec<Vec<u8>>, super::Refused> {
    Err(super::Refused::InvalidData)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::WindowsProgramming::{
        DRIVE_CDROM, DRIVE_NO_ROOT_DIR, DRIVE_REMOTE, DRIVE_REMOVABLE, DRIVE_UNKNOWN,
    };

    #[test]
    fn valid_final_path_len_drive_types_and_open_file_work_on_windows() {
        assert_eq!(valid_final_path_len(0), None);
        assert_eq!(valid_final_path_len(1), Some(1));
        assert_eq!(valid_final_path_len((LONGEST_PATH - 1) as u32), Some(LONGEST_PATH - 1));
        assert_eq!(valid_final_path_len(LONGEST_PATH as u32), None);

        // Verify all required NT/Win32 bitmask flags are present (kills `|` -> `&`).
        assert_ne!(DIR_ACCESS & FILE_TRAVERSE, 0);
        assert_ne!(DIR_ACCESS & FILE_READ_ATTRIBUTES, 0);
        assert_ne!(DIR_ACCESS & SYNCHRONIZE, 0);
        assert_ne!(SHARE_ALL & FILE_SHARE_READ, 0);
        assert_ne!(SHARE_ALL & FILE_SHARE_WRITE, 0);
        assert_ne!(SHARE_ALL & FILE_SHARE_DELETE, 0);
        assert_ne!(DIR_OPTIONS & FILE_DIRECTORY_FILE, 0);
        assert_ne!(DIR_OPTIONS & FILE_OPEN_REPARSE_POINT, 0);
        assert_ne!(DIR_OPTIONS & FILE_SYNCHRONOUS_IO_NONALERT, 0);
        assert_ne!(LEAF_OPTIONS & FILE_NON_DIRECTORY_FILE, 0);
        assert_ne!(LEAF_OPTIONS & FILE_OPEN_REPARSE_POINT, 0);
        assert_ne!(LEAF_OPTIONS & FILE_SYNCHRONOUS_IO_NONALERT, 0);
        assert_eq!(CONTENTS_OPTIONS, LEAF_OPTIONS & !FILE_OPEN_REPARSE_POINT);

        // Post-open drive predicate.
        assert!(opened_on_a_local_drive(br"C:\tmp\a.png"));
        assert!(!opened_on_a_local_drive(br"C:\tmp\NUL"));
        assert!(!opened_on_a_local_drive(br"\\server\share\a.png"));
        let not_local = (b'A'..=b'Z').find(|&d| !is_local_drive(d)).expect("a drive letter that is not in use");
        assert!(!opened_on_a_local_drive(format!(r"{}:\tmp\a.png", not_local as char).as_bytes()));

        assert!(drive_type_allowed(DRIVE_FIXED));
        assert!(drive_type_allowed(DRIVE_RAMDISK));
        assert!(!drive_type_allowed(DRIVE_REMOTE));
        assert!(!drive_type_allowed(DRIVE_REMOVABLE));
        assert!(!drive_type_allowed(DRIVE_CDROM));
        assert!(!drive_type_allowed(DRIVE_UNKNOWN));
        assert!(!drive_type_allowed(DRIVE_NO_ROOT_DIR));
        assert!((b'A'..=b'Z').any(|d| !is_local_drive(d)), "at least one drive letter must be non-local/unmounted");

        assert!(nt_status_ok(0));
        assert!(nt_status_ok(1));
        assert!(!nt_status_ok(-1));

        let dir = tempfile::tempdir().expect("tempdir");
        let file_path = dir.path().join("img.bin");
        std::fs::write(&file_path, b"pixels").expect("write");

        let mut opened = open_file(file_path.to_string_lossy().as_bytes()).expect("open valid regular file");
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut opened, &mut buf).expect("read opened file");
        assert_eq!(buf, b"pixels");

        // Forward-slash drive paths also work cleanly via handle-relative traversal.
        let slash_path = file_path.to_string_lossy().replace('\\', "/");
        assert!(open_file(slash_path.as_bytes()).is_some());

        // Relative paths, drive-relative paths, `..`, directories, devices, and NUL bytes are refused.
        assert!(open_file(b"img.bin").is_none());
        assert!(open_file(br".\img.bin").is_none());
        assert!(open_file(br"\img.bin").is_none());
        assert!(open_file(b"C:img.bin").is_none());
        assert!(open_file(dir.path().join(r"..\img.bin").to_string_lossy().as_bytes()).is_none());
        assert!(open_file(dir.path().to_string_lossy().as_bytes()).is_none());
        assert!(open_file(b"NUL").is_none());
        assert!(open_file(b"bad\0path").is_none());
        assert_eq!(shared_memory(b"/shm", |_| Ok(0..1)), Err(super::super::Refused::InvalidData));

        // Unprivileged NTFS directory junction must be refused during handle-relative traversal.
        let target_dir = dir.path().join("real-target");
        std::fs::create_dir(&target_dir).expect("mkdir target");
        std::fs::write(target_dir.join("secret.bin"), b"pixels").expect("write target");
        let junction_dir = dir.path().join("junc");
        let status = std::process::Command::new("cmd.exe")
            .args(["/C", "mklink", "/J"])
            .arg(&junction_dir)
            .arg(&target_dir)
            .status()
            .expect("mklink /J");
        assert!(status.success(), "unprivileged mklink /J must succeed on Windows");
        assert!(
            open_file(junction_dir.join("secret.bin").to_string_lossy().as_bytes()).is_none(),
            "open_file must refuse files reached through an intermediate NTFS directory junction"
        );
        // Directly verify `is_directory` rejects an open junction handle (kills `-> true`).
        let junction = open_directory(&junction_dir, 0);
        assert!(!is_directory(&junction), "a junction is a link, not a directory");
        assert!(is_directory(&open_directory(&target_dir, 0)));
    }

    /// Opens the directory at `path` itself, a link or not.
    fn open_directory(path: &std::path::Path, access: u32) -> File {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT};
        std::fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES | access)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .expect("open directory")
    }

    /// Gives the file or directory at `path` a reparse point with `tag`, which no part of Windows knows
    /// (<https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-reparse_guid_data_buffer>).
    fn set_reparse_tag(path: &std::path::Path, tag: u32) {
        use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES;
        use windows_sys::Win32::System::IO::DeviceIoControl;
        /// `CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 41, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)`
        const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
        // The tag, the length of the data (none), two reserved bytes and a GUID.
        let mut buffer = tag.to_le_bytes().to_vec();
        buffer.extend([0; 4]);
        buffer.extend(*b"apack-image-test");
        let file = open_directory(path, FILE_WRITE_ATTRIBUTES);
        let mut returned = 0u32;
        // SAFETY: `file` is open, `buffer` is a live input buffer of the length given, there is no output
        // buffer, and `returned` is a valid out-pointer.
        let set = unsafe {
            DeviceIoControl(
                file.as_raw_handle() as HANDLE,
                FSCTL_SET_REPARSE_POINT,
                buffer.as_ptr().cast(),
                buffer.len() as u32,
                std::ptr::null_mut(),
                0,
                &raw mut returned,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(set, 0, "set a reparse point: {}", std::io::Error::last_os_error());
    }

    /// OneDrive marks its directories with reparse points that are no links; this stands in for one.
    #[test]
    fn a_reparse_point_that_is_no_link_is_gone_through() {
        /// The directory may have children. It is not a name surrogate, nor one of Microsoft's.
        const TAG: u32 = 0x1000_0ABC;
        let dir = tempfile::tempdir().expect("tempdir");
        let marked = dir.path().join("marked");
        std::fs::create_dir(&marked).expect("mkdir");
        let image = marked.join("img.bin");
        std::fs::write(&image, b"pixels").expect("write");
        set_reparse_tag(&marked, TAG);
        assert_ne!(open_directory(&marked, 0).metadata().unwrap().file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT, 0);
        let mut opened = open_file(image.to_string_lossy().as_bytes()).expect("open below the marked directory");
        let mut contents = Vec::new();
        std::io::Read::read_to_end(&mut opened, &mut contents).expect("read");
        assert_eq!(contents, b"pixels");

        // A file whose reparse point nothing answers for has no contents to give.
        let unanswered = dir.path().join("unanswered.bin");
        std::fs::write(&unanswered, b"pixels").expect("write");
        set_reparse_tag(&unanswered, TAG);
        assert!(open_file(unanswered.to_string_lossy().as_bytes()).is_none());
    }

    #[test]
    fn the_directories_on_the_way_are_opened_one_by_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nested = dir.path().join("a").join("b");
        std::fs::create_dir_all(&nested).expect("mkdir");
        let opened = |components: &[&str]| {
            let (last, rest) = open_directories(open_directory(dir.path(), FILE_TRAVERSE), components)?;
            Some((file_id(&last).expect("id"), rest.len()))
        };
        let id = |path: &std::path::Path| file_id(&open_directory(path, 0)).expect("id");
        assert_eq!(opened(&["a", "b", "img.bin"]), Some((id(&nested), 1)));
        assert_eq!(opened(&["img.bin"]), Some((id(dir.path()), 1)));
        let up_to_a = Some((id(&dir.path().join("a")), 2));
        assert_eq!(opened(&["a", "missing", "img.bin"]), up_to_a, "what cannot be opened is left");
        assert_eq!(opened(&[]), None);
    }

    #[test]
    fn a_file_is_known_by_its_id() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::write(&a, b"").expect("write");
        std::fs::write(&b, b"").expect("write");
        let id = |path| file_id(&File::open(path).expect("open")).expect("id");
        assert_eq!(id(&a), id(&a));
        assert_ne!(id(&a), id(&b));

        let open = |path| File::open(path).expect("open");
        assert!(if_same_file(open(&a), &open(&a)).is_some());
        assert!(if_same_file(open(&b), &open(&a)).is_none(), "another file was put in its place");
        assert_eq!(CONTENTS_OPTIONS | FILE_OPEN_REPARSE_POINT, LEAF_OPTIONS, "opened alike, but for its reparse point");
    }

    #[test]
    fn a_reparse_point_is_told_from_the_other_attributes() {
        use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_NORMAL};
        assert!(!has_reparse_point(FILE_ATTRIBUTE_NORMAL));
        assert!(!has_reparse_point(FILE_ATTRIBUTE_ARCHIVE));
        assert!(has_reparse_point(FILE_ATTRIBUTE_REPARSE_POINT));
        assert!(has_reparse_point(FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_REPARSE_POINT));
    }

    /// A directory that this user may not open, but may go through.
    #[test]
    fn a_file_below_a_directory_that_may_not_be_opened_is_opened_unless_a_link_is_on_the_way() {
        let icacls = |path: &std::path::Path, args: &[&str]| {
            let status = std::process::Command::new("icacls.exe")
                .arg(path)
                .args(args)
                .stdout(std::process::Stdio::null())
                .status()
                .expect("run icacls");
            assert!(status.success(), "icacls {args:?}");
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let locked = dir.path().join("locked");
        let real = locked.join("real");
        std::fs::create_dir_all(&real).expect("mkdir");
        std::fs::write(real.join("img.bin"), b"pixels").expect("write");
        let status = std::process::Command::new("cmd.exe")
            .args(["/C", "mklink", "/J"])
            .args([locked.join("junc"), real.clone()])
            .status()
            .expect("mklink /J");
        assert!(status.success());
        // `*S-1-1-0` is everyone and `X` is `FILE_TRAVERSE`.
        icacls(&locked, &["/deny", "*S-1-1-0:(X)"]);
        let opens = |path: std::path::PathBuf| open_file(path.to_string_lossy().as_bytes()).is_some();
        let (direct, through_link) = (opens(real.join("img.bin")), opens(locked.join("junc").join("img.bin")));
        icacls(&locked, &["/remove:d", "*S-1-1-0"]);
        assert!(direct, "it can be read by its path, so it can be shown");
        assert!(!through_link, "a link is refused there too");
    }

    #[test]
    fn an_image_on_a_substituted_drive_is_opened() {
        struct Substituted(String);
        impl Drop for Substituted {
            fn drop(&mut self) {
                let _ = std::process::Command::new("subst.exe").args([self.0.as_str(), "/D"]).status();
            }
        }
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("img.bin"), b"pixels").expect("write");
        // SAFETY: the root path is NUL-terminated UTF-16.
        let kind = |d: u8| unsafe { GetDriveTypeW([u16::from(d), u16::from(b':'), u16::from(b'\\'), 0].as_ptr()) };
        let free = (b'D'..=b'Z').rev().find(|&d| kind(d) == DRIVE_NO_ROOT_DIR).expect("a free drive letter");
        let drive = Substituted(format!("{}:", free as char));
        let status = std::process::Command::new("subst.exe").arg(&drive.0).arg(dir.path()).status().expect("subst");
        assert!(status.success());
        assert!(open_file(format!(r"{}\img.bin", drive.0).as_bytes()).is_some());
    }
}
