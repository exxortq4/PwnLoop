import os
import shlex
import shutil
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field


@dataclass
class ExecResult:
    exit_code: int | None = None
    output: str = ""
    timed_out: bool = False
    error: str = ""
    duration: float = 0.0
    argv: list = field(default_factory=list)


class Sandbox:
    def __init__(self, settings, logger, project_root):
        self.settings = settings
        self.logger = logger
        self.project_root = str(project_root)

    @property
    def mode(self):
        return self.settings.section("isolation")["mode"]

    def resolve_binary(self, name):
        if not name:
            return None
        if self.mode == "docker":
            return shutil.which("docker")
        return shutil.which(name)

    def tool_available(self, name):
        if not name:
            return True
        if self.mode == "docker":
            return shutil.which("docker") is not None
        return shutil.which(name) is not None

    def _clean_env(self, job_dir, tmp_dir):
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": job_dir,
            "TMPDIR": tmp_dir,
            "TMP": tmp_dir,
            "TEMP": tmp_dir,
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "TERM": "dumb",
            "PYTHONUNBUFFERED": "1",
            "PYTHONIOENCODING": "utf-8",
        }
        if os.name == "nt":
            for key in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "USERPROFILE",
                        "APPDATA", "LOCALAPPDATA", "PROGRAMFILES", "PROGRAMDATA",
                        "NUMBER_OF_PROCESSORS", "OS"):
                if key in os.environ:
                    env[key] = os.environ[key]
        return env

    def _make_limits(self, timeout, iso):
        fsize = int(iso["fsize_mb"]) * 1024 * 1024
        cpu_soft = max(5, int(timeout) + 10)

        def _limits():
            try:
                import resource
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
                resource.setrlimit(resource.RLIMIT_FSIZE, (fsize, fsize))
                resource.setrlimit(resource.RLIMIT_CPU, (cpu_soft, cpu_soft + 5))
                resource.setrlimit(resource.RLIMIT_NOFILE, (512, 512))
            except Exception:
                pass

        return _limits

    @staticmethod
    def kill_tree(proc):
        if proc is None or proc.poll() is not None:
            return
        try:
            if os.name == "posix":
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except Exception:
                    proc.kill()
            else:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    capture_output=True, timeout=10,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def build_argv(self, argv, job_dir):
        iso = self.settings.section("isolation")
        argv = [str(a) for a in argv]
        if not argv:
            return argv
        if iso["mode"] == "docker":
            return [
                "docker", "run", "--rm",
                "--network", "host",
                "--memory", str(iso["mem_limit"]),
                "--cpus", str(iso["cpus"]),
                "--pids-limit", str(iso["pids_limit"]),
                "--cap-drop", "ALL",
                "-v", f"{os.path.abspath(job_dir)}:/work",
                "-w", "/work",
                "-e", "HOME=/work",
                str(iso["docker_image"]),
            ] + argv
        return argv

    def run(self, argv, timeout, job_dir, on_spawn=None):
        timeout = max(1, int(timeout or self.settings.section("runner")["default_timeout"]))
        os.makedirs(job_dir, exist_ok=True)
        tmp_dir = os.path.join(job_dir, "tmp")
        os.makedirs(tmp_dir, exist_ok=True)
        env = self._clean_env(job_dir, tmp_dir)
        full_argv = self.build_argv(argv, job_dir)

        popen_kwargs = dict(
            cwd=job_dir, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True
            if self.mode != "docker":
                popen_kwargs["preexec_fn"] = self._make_limits(timeout, self.settings.section("isolation"))
        else:
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

        start = time.time()
        try:
            proc = subprocess.Popen(full_argv, **popen_kwargs)
        except OSError as e:
            return ExecResult(None, "", error=f"не удалось запустить команду: {e}", argv=argv)

        if on_spawn:
            try:
                on_spawn(proc)
            except Exception:
                pass

        max_bytes = int(self.settings.section("runner")["max_output_kb"]) * 1024
        buf = bytearray()
        state = {"total": 0, "truncated": False}
        buf_lock = threading.Lock()

        def _reader():
            try:
                while True:
                    chunk = proc.stdout.read(8192)
                    if not chunk:
                        break
                    state["total"] += len(chunk)
                    with buf_lock:
                        room = max_bytes - len(buf)
                        if room > 0:
                            buf.extend(chunk[:room])
                        if len(chunk) > max(room, 0):
                            state["truncated"] = True
            except Exception:
                pass

        reader = threading.Thread(target=_reader, daemon=True, name="sandbox-reader")
        reader.start()

        timed_out = False
        try:
            exit_code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            self.kill_tree(proc)
            try:
                exit_code = proc.wait(timeout=5)
            except Exception:
                exit_code = None
        reader.join(timeout=3)
        try:
            proc.stdout.close()
        except Exception:
            pass

        output = bytes(buf).decode("utf-8", errors="replace")
        if state["truncated"]:
            output += f"\n... [вывод обрезан: всего {state['total']} байт, лимит {max_bytes}]"
        return ExecResult(
            exit_code=exit_code,
            output=output,
            timed_out=timed_out,
            error="таймаут" if timed_out else "",
            duration=round(time.time() - start, 3),
            argv=argv,
        )


def split_command(command):
    try:
        return shlex.split(command, posix=(os.name == "posix"))
    except ValueError:
        return command.split()
