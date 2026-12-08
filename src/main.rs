#![forbid(unsafe_code)]
//! SigmaOS-build-isolation — bubblewrap sandbox CLI.
//!
//! Commands:
//!   test                        probe bwrap works (`--unshare-all true`)
//!   run [opts] -- <cmd...>       run command in sandbox
//!   argv [opts] -- <cmd...>      print the generated bwrap argv
//!
//! Options (before `--`):
//!   --net                       keep network (default: unshared)
//!   --userns|--nounshare-user   toggle user ns (default on)
//!   --bind SRC:DST[:ro]         add bind mount (repeatable)
//!   --tmpfs PATH                add tmpfs (repeatable)
//!   --clearenv                  start with empty environment
//!   --no-die                    don't die with parent
//!   --no-proc                   don't mount /proc
//!   --no-dev                    don't mount /dev
//!   --preset minimal|build     preset sandbox profile
//!
//! Env: SIGMAOS_BWRAP.

use std::process::ExitCode;

use build_isolation::{bwrap_available, test_sandbox, Bind, Sandbox, Tmpfs};

fn usage() -> ExitCode {
    eprintln!("usage: sigmaos-build-isolation <test|run|argv> [opts] -- <cmd...>");
    ExitCode::from(2)
}

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("sigmaos-build-isolation: {msg}");
    ExitCode::from(1)
}

fn parse_spec(args: &[String]) -> Result<(Sandbox, Vec<String>), String> {
    // default: full isolation like a distro build chroot
    let mut s = Sandbox {
        unshare_user: true,
        unshare_net: true,
        unshare_ipc: true,
        unshare_pid: true,
        unshare_uts: true,
        unshare_cgroup: true,
        clear_env: false,
        die_with_parent: true,
        proc: true,
        dev: true,
        binds: vec![Bind {
            src: "/".into(),
            dst: "/".into(),
            ro: true,
        }],
        tmpfs: vec![Tmpfs { dst: "/tmp".into() }],
        extra: Vec::new(),
        command: Vec::new(),
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                s.command = args[i + 1..].to_vec();
                return Ok((s, Vec::new()));
            }
            "--net" => s.unshare_net = false,
            "--nounshare-user" => s.unshare_user = false,
            "--userns" => s.unshare_user = true,
            "--clearenv" => s.clear_env = true,
            "--no-die" => s.die_with_parent = false,
            "--no-proc" => s.proc = false,
            "--no-dev" => s.dev = false,
            "--bind" => {
                i += 1;
                let spec = args.get(i).ok_or("--bind needs SRC:DST[:ro]")?;
                let parts: Vec<&str> = spec.split(':').collect();
                if parts.len() < 2 {
                    return Err(format!("bad --bind spec: {spec}"));
                }
                let ro = parts.last() == Some(&"ro");
                let (src, dst) = if ro {
                    (parts[0].to_string(), parts[1..parts.len() - 1].join(":"))
                } else {
                    (parts[0].to_string(), parts[1..].join(":"))
                };
                s.binds.push(Bind { src, dst, ro });
            }
            "--tmpfs" => {
                i += 1;
                let p = args.get(i).ok_or("--tmpfs needs PATH")?;
                s.tmpfs.push(Tmpfs { dst: p.clone() });
            }
            "--preset" => {
                i += 1;
                match args.get(i).map(String::as_str) {
                    Some("minimal") => s = Sandbox::minimal_build(),
                    Some("build") => {} // already the default
                    other => return Err(format!("unknown preset: {other:?}")),
                }
            }
            other => return Err(format!("unknown option: {other}")),
        }
        i += 1;
    }
    Ok((s, Vec::new()))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        return usage();
    };
    match cmd.as_str() {
        "test" => {
            if !bwrap_available() {
                return fail("bwrap not installed");
            }
            match test_sandbox() {
                Ok(st) if st.success() => {
                    println!("sandbox OK");
                    ExitCode::SUCCESS
                }
                Ok(st) => fail(format!("sandbox probe failed: {st}")),
                Err(e) => fail(format!("probe failed: {e}")),
            }
        }
        "run" | "argv" => {
            if !bwrap_available() {
                return fail("bwrap not installed");
            }
            let (sandbox, _) = match parse_spec(&args[1..]) {
                Ok(x) => x,
                Err(e) => return fail(e),
            };
            if sandbox.command.is_empty() {
                return fail("no command given (use -- <cmd...>)");
            }
            if cmd == "argv" {
                println!("{}", sandbox.print_argv());
                return ExitCode::SUCCESS;
            }
            match sandbox.run() {
                Ok(st) => {
                    if st.success() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(st.code().unwrap_or(1) as u8)
                    }
                }
                Err(e) => fail(format!("run failed: {e}")),
            }
        }
        _ => usage(),
    }
}
