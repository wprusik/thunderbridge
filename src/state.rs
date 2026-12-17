//! Shared state location and private, atomic file replacement.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static OVERRIDE: OnceLock<PathBuf> = OnceLock::new();

pub fn set_dir(path: PathBuf) -> io::Result<()> {
    if !path.is_absolute() {
        return Err(io::Error::other("state directory must be absolute"));
    }
    OVERRIDE.set(path).map_err(|_| io::Error::other("state directory already set"))
}

pub fn dir() -> io::Result<PathBuf> {
    let path = match OVERRIDE.get() {
        Some(path) => path.clone(),
        None => directories::ProjectDirs::from("", "", "thunderbridge")
            .ok_or_else(|| io::Error::other("config directory unavailable"))?
            .config_dir()
            .to_path_buf(),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().recursive(true).mode(0o700).create(&path)?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(&path)?;
    Ok(path)
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.write(true);
    options
}

pub fn lock(path: &Path) -> io::Result<File> {
    let file = lock_file(path)?;
    file.lock()?;
    Ok(file)
}

pub fn lock_file(path: &Path) -> io::Result<File> {
    private_options().read(true).create(true).truncate(false).open(path)
}

pub fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| io::Error::other("randomness unavailable"))?;
    let tmp = path.with_file_name(format!(".thunderbridge-{}.tmp", hex::encode(random)));
    let mut file = private_options().create_new(true).open(&tmp)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let result = written.and_then(|()| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}
