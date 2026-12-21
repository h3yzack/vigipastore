use std::{
    fs,
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{DirBuilderExt, FileTypeExt, MetadataExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::PathBuf,
    time::Duration,
};
use zeroize::Zeroizing;

const MAX_FRAME: usize = 64 * 1024;
const TIMEOUT: Duration = Duration::from_millis(750);

fn uid() -> libc::uid_t {
    // getuid has no memory arguments.
    unsafe { libc::getuid() }
}

pub(super) fn same_user(stream: &UnixStream) -> bool {
    let mut peer = 0;
    let mut group = 0;
    // Both output pointers refer to live values with the types getpeereid expects.
    let result = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut peer, &mut group) };
    result == 0 && peer == uid()
}

fn socket_path(create: bool) -> io::Result<PathBuf> {
    let directory = PathBuf::from(format!(
        "/tmp/vigipastore-chrome-{}-{}",
        uid(),
        if cfg!(vigipastore_development_profile) {
            "dev"
        } else {
            "app"
        }
    ));
    if create {
        match fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    let metadata = fs::symlink_metadata(&directory)?;
    if !metadata.is_dir() || metadata.uid() != uid() || metadata.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(directory.join("app.sock"))
}

pub(super) fn listen() -> io::Result<UnixListener> {
    let path = socket_path(true)?;
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_socket() && metadata.uid() == uid() => {
            match UnixStream::connect(&path) {
                Ok(_) => return Err(io::ErrorKind::AddrInUse.into()),
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(&path)?;
                }
                Err(error) => return Err(error),
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
        _ => return Err(io::ErrorKind::PermissionDenied.into()),
    }
    UnixListener::bind(path)
}

pub(super) fn configure(stream: &UnixStream) -> io::Result<()> {
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))
}

pub(super) fn read_frame(reader: &mut impl Read) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut header = [0; 4];
    reader.read_exact(&mut header)?;
    let length = u32::from_ne_bytes(header) as usize;
    if length == 0 || length > MAX_FRAME {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut frame = Zeroizing::new(vec![0; length]);
    reader.read_exact(&mut frame)?;
    Ok(frame)
}

pub(super) fn write_frame(writer: &mut impl Write, frame: &[u8]) -> io::Result<()> {
    if frame.is_empty() || frame.len() > MAX_FRAME {
        return Err(io::ErrorKind::InvalidData.into());
    }
    writer.write_all(&(frame.len() as u32).to_ne_bytes())?;
    writer.write_all(frame)?;
    writer.flush()
}

pub fn native_host(origin: &str) {
    if super::extension_origin().as_deref() != Some(origin) {
        return;
    }
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    while let Ok(request) = read_frame(&mut input) {
        let response = (|| -> io::Result<_> {
            let path = socket_path(false)?;
            let metadata = fs::symlink_metadata(&path)?;
            if !metadata.file_type().is_socket() || metadata.uid() != uid() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let mut stream = UnixStream::connect(path)?;
            if !same_user(&stream) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            configure(&stream)?;
            write_frame(&mut stream, &request)?;
            read_frame(&mut stream)
        })();
        let frame = response
            .as_deref()
            .map_or(br#"{"state":"unavailable"}"#.as_slice(), Vec::as_slice);
        if write_frame(&mut output, frame).is_err() {
            break;
        }
    }
}
