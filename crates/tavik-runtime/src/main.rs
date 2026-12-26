use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tavik_common::constants::default_state_dir;
use tavik_runtime::{ContainerExecutor, Spec};

#[derive(Parser, Debug)]
#[command(
    name = "tavikr",
    about = "TAVIK OCI Container Runtime",
    version = tavik_common::constants::ENGINE_VERSION
)]
struct Cli {
    /// Root directory for container runtime state
    #[arg(long, env = "TAVIK_ROOT")]
    root: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Create an OCI container from a bundle
    Create {
        /// Container identifier
        container_id: String,

        /// Path to the OCI container bundle directory
        #[arg(short, long)]
        bundle: PathBuf,
    },

    /// Start an previously created container
    Start {
        /// Container identifier
        container_id: String,
    },

    /// Query the current OCI state of a container
    State {
        /// Container identifier
        container_id: String,
    },

    /// Send a signal to a container's init process
    Kill {
        /// Container identifier
        container_id: String,

        /// Signal number or name (e.g. 15 or SIGTERM)
        signal: String,
    },

    /// Delete a container and release runtime resources
    Delete {
        /// Container identifier
        container_id: String,

        /// Force deletion even if running
        #[arg(short, long)]
        force: bool,
    },

    /// Output a standard default OCI spec (config.json)
    Spec,

    /// Internal container init entrypoint
    #[command(name = "init")]
    Init {
        /// Container identifier
        id: String,

        /// State directory
        #[arg(long)]
        state_dir: PathBuf,
    },

    /// Execute a command inside an existing running container's namespaces
    Exec {
        /// Target container init PID on the host
        #[arg(long)]
        pid: u32,

        /// Working directory inside the container
        #[arg(long)]
        cwd: Option<String>,

        /// Extra environment variables (KEY=VALUE)
        #[arg(long = "env")]
        env: Vec<String>,

        /// Command and arguments to execute
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
}

fn parse_signal(sig: &str) -> i32 {
    match sig.to_uppercase().as_str() {
        "SIGTERM" | "15" => 15,
        "SIGKILL" | "9" => 9,
        "SIGINT" | "2" => 2,
        "SIGHUP" | "1" => 1,
        "SIGQUIT" | "3" => 3,
        "SIGSTOP" | "19" => 19,
        "SIGCONT" | "18" => 18,
        other => other.parse::<i32>().unwrap_or(15),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let state_dir = cli
        .root
        .unwrap_or_else(|| default_state_dir().join("runtime"));

    let executor = ContainerExecutor::new(state_dir)?;

    match cli.command {
        Commands::Create {
            container_id,
            bundle,
        } => {
            let state = executor.create(&container_id, &bundle)?;
            println!("{}", serde_json::to_string_pretty(&state)?);
        }
        Commands::Start { container_id } => {
            let state = executor.start(&container_id)?;
            println!("{}", serde_json::to_string_pretty(&state)?);
        }
        Commands::State { container_id } => {
            let state = executor.load_state(&container_id)?;
            println!("{}", serde_json::to_string_pretty(&state)?);
        }
        Commands::Kill {
            container_id,
            signal,
        } => {
            let sig_num = parse_signal(&signal);
            executor.kill(&container_id, sig_num)?;
            println!("Signal {} sent to container {}", signal, container_id);
        }
        Commands::Delete {
            container_id,
            force,
        } => {
            executor.delete(&container_id, force)?;
            println!("Container {} deleted", container_id);
        }
        Commands::Spec => {
            let spec = Spec::default_linux();
            println!("{}", serde_json::to_string_pretty(&spec)?);
        }
        Commands::Init { id, state_dir } => {
            if let Err(e) = tavik_runtime::init::run_init_trampoline(&state_dir, &id) {
                eprintln!("tavikr init error: {}", e);
                tavik_runtime::init::record_init_error(&state_dir.join(&id), &e);
                std::process::exit(1);
            }
        }
        Commands::Exec {
            pid,
            cwd,
            env,
            command,
        } => {
            let exit_code = run_exec(pid, cwd.as_deref(), &env, &command)?;
            std::process::exit(exit_code);
        }
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn run_exec(
    target_pid: u32,
    cwd: Option<&str>,
    env_overrides: &[String],
    command: &[String],
) -> Result<i32, Box<dyn std::error::Error>> {
    use std::ffi::CString;
    use std::fs::File;
    use std::os::unix::io::AsRawFd;
    use std::os::unix::process::CommandExt;

    if command.is_empty() {
        return Err("exec command cannot be empty".into());
    }

    // Open target namespaces BEFORE calling setns so /proc/<pid>/ns/* remains reachable.
    // Order matters: user namespace MUST be joined first (for caps in rootless containers),
    // and mnt namespace MUST be joined after user.
    let ns_specs = [
        ("user", libc::CLONE_NEWUSER),
        ("ipc", libc::CLONE_NEWIPC),
        ("uts", libc::CLONE_NEWUTS),
        ("net", libc::CLONE_NEWNET),
        ("pid", libc::CLONE_NEWPID),
        ("mnt", libc::CLONE_NEWNS),
    ];

    let mut open_fds: Vec<(&str, i32, File)> = Vec::new();
    for (name, flag) in ns_specs {
        let target_path = format!("/proc/{}/ns/{}", target_pid, name);
        let self_path = format!("/proc/self/ns/{}", name);
        let target_link = match std::fs::read_link(&target_path) {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("Failed to stat {}: {}", target_path, e).into()),
        };
        if let Ok(self_link) = std::fs::read_link(&self_path) {
            if self_link == target_link {
                continue;
            }
        }
        let file = File::open(&target_path)
            .map_err(|e| format!("Failed to open {}: {}", target_path, e))?;
        open_fds.push((name, flag, file));
    }

    for (name, flag, file) in open_fds {
        let rc = unsafe { libc::setns(file.as_raw_fd(), flag) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("setns({}, {}) failed: {}", target_pid, name, err).into());
        }
        drop(file);
    }

    // Fork so the joined PID namespace takes effect for the exec'd child process.
    let child_pid = unsafe { libc::fork() };
    if child_pid < 0 {
        return Err(format!("fork() failed: {}", std::io::Error::last_os_error()).into());
    }

    if child_pid == 0 {
        // Inside child process (now in container's namespaces).
        let target_cwd = cwd.unwrap_or("/");
        if let Ok(c_cwd) = CString::new(target_cwd) {
            let rc = unsafe { libc::chdir(c_cwd.as_ptr()) };
            if rc != 0 {
                eprintln!(
                    "tavikr exec: chdir({}) failed: {}",
                    target_cwd,
                    std::io::Error::last_os_error()
                );
                unsafe { libc::_exit(126) };
            }
        } else {
            eprintln!("tavikr exec: invalid cwd '{}'", target_cwd);
            unsafe { libc::_exit(126) };
        }

        let mut cmd = std::process::Command::new(&command[0]);
        if command.len() > 1 {
            cmd.args(&command[1..]);
        }
        for pair in env_overrides {
            if let Some((k, v)) = pair.split_once('=') {
                cmd.env(k, v);
            }
        }
        let err = cmd.exec();
        eprintln!("tavikr exec: failed to execute '{}': {}", command[0], err);
        unsafe { libc::_exit(127) };
    }

    let mut status: libc::c_int = 0;
    loop {
        let rc = unsafe { libc::waitpid(child_pid, &mut status, 0) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(format!("waitpid({}) failed: {}", child_pid, err).into());
        }
        break;
    }

    if libc::WIFEXITED(status) {
        Ok(libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        Ok(128 + libc::WTERMSIG(status))
    } else {
        Ok(1)
    }
}

#[cfg(not(target_os = "linux"))]
fn run_exec(
    _target_pid: u32,
    _cwd: Option<&str>,
    _env_overrides: &[String],
    _command: &[String],
) -> Result<i32, Box<dyn std::error::Error>> {
    Err("tavikr exec requires Linux namespaces (setns)".into())
}
