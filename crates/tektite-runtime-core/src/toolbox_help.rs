//! Per-applet `--help` registry for all 82 `tekbox` applets + BusyBox `--install <dir>` symlink creator.

#![cfg_attr(not(unix), allow(unused_mut, unused_variables))]

use std::fs;
use std::io::{self, Write};
use std::path::Path;

/// Create BusyBox-style symlinks for every applet in `applets_csv` pointing to the running `tekbox` binary.
pub fn install_symlinks(dir: &str, applets_csv: &str) -> i64 {
    let Ok(exe) = std::env::current_exe().and_then(fs::canonicalize) else {
        let _ = writeln!(io::stderr(), "tekbox: cannot determine own executable path");
        return 1;
    };
    let dst_dir = Path::new(dir);
    if fs::create_dir_all(dst_dir).is_err() {
        let _ = writeln!(io::stderr(), "tekbox: cannot create directory `{dir}`");
        return 1;
    }
    let mut created = 0i64;
    for name in applets_csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let link = dst_dir.join(name);
        if fs::symlink_metadata(&link).is_ok() {
            let _ = fs::remove_file(&link);
        }
        #[cfg(unix)]
        {
            if std::os::unix::fs::symlink(&exe, &link).is_err() {
                let _ = writeln!(
                    io::stderr(),
                    "tekbox: failed to symlink `{}` -> `{}`",
                    link.display(),
                    exe.display()
                );
                return 1;
            }
            created += 1;
        }
        #[cfg(not(unix))]
        {
            let _ = link;
            return 1;
        }
    }
    let _ = writeln!(
        io::stdout(),
        "installed {created} tekbox symlinks in {dir} -> {}",
        exe.display()
    );
    0
}

/// Return a crisp, consistent `Usage / Options / Examples` help page for any of the 82 applets.
#[must_use]
pub fn applet_help(name: &str) -> String {
    let body = match name {
        "cat" => {
            "Usage: cat [-n] [FILE...]\n\nConcatenate FILE(s) to standard output.\n\nOptions:\n  -n, --number   Number all output lines\n  -h, --help     Show this help"
        }
        "wc" => {
            "Usage: wc [-lwcL] [FILE...]\n\nPrint newline, word, byte, and max line-length counts (parallel AVX2).\n\nOptions:\n  -l             Print newline counts\n  -w             Print word counts\n  -c             Print byte counts (O(1) stat on regular files)\n  -L             Print maximum display line length\n  -h, --help     Show this help"
        }
        "head" => {
            "Usage: head [-n LINES | -c BYTES] [-q|-v] [FILE...]\n\nOutput the first part of files (default 10 lines).\n\nOptions:\n  -n NUM         Print the first NUM lines\n  -c NUM         Print the first NUM bytes\n  -q, --quiet    Never print file headers\n  -v, --verbose  Always print file headers\n  -h, --help     Show this help"
        }
        "tail" => {
            "Usage: tail [-n LINES | -c BYTES] [-f] [-q|-v] [FILE...]\n\nOutput the last part of files (default 10 lines).\n\nOptions:\n  -n NUM         Output the last NUM lines\n  -c NUM         Output the last NUM bytes\n  -f, --follow   Output appended data as the file grows\n  -q, --quiet    Never print file headers\n  -v, --verbose  Always print file headers\n  -h, --help     Show this help"
        }
        "sort" => {
            "Usage: sort [-nrfcbu] [-t SEP] [-k FIELD] [-o OUT] [FILE...]\n\nSort lines of text files (adaptive MSB radix parallel sort).\n\nOptions:\n  -n             Compare according to numerical value\n  -r             Reverse the result of comparisons\n  -u             Output only unique lines\n  -f             Fold lowercase to uppercase (case-insensitive)\n  -c             Check whether input is sorted (exit 1 if not)\n  -t SEP         Use SEP as field separator\n  -k FIELD       Sort via 1-based field index (e.g. -k 2)\n  -o FILE        Write result to FILE instead of stdout\n  -h, --help     Show this help"
        }
        "uniq" => {
            "Usage: uniq [-cdu i] [INPUT [OUTPUT]]\n\nFilter adjacent matching lines.\n\nOptions:\n  -c             Prefix lines by occurrence count\n  -d             Only print duplicate lines\n  -u             Only print unique lines\n  -i             Ignore differences in case\n  -h, --help     Show this help"
        }
        "cut" => {
            "Usage: cut [-d DELIM] [-f LIST | -c LIST] [-s] [FILE...]\n\nRemove sections from each line of files.\n\nOptions:\n  -d DELIM       Use DELIM instead of TAB for field delimiter\n  -f LIST        Select fields (e.g. 1, 1,3, 2-4, 3-)\n  -c LIST        Select character/byte positions (e.g. 1-10, 5-)\n  -s             Do not print lines not containing delimiter\n  -h, --help     Show this help"
        }
        "grep" => {
            "Usage: grep [-ivnclLqwrH] [--color=auto|always|never] PATTERN [FILE...]\n\nSearch for PATTERN in files (AVX2 SIMD + mmap).\n\nOptions:\n  -i             Ignore case distinctions\n  -v             Select non-matching lines\n  -n             Prefix output with 1-based line number\n  -c             Print only a count of matching lines\n  -l             Print only names of files with matches\n  -L             Print only names of files without matches\n  -q             Quiet; exit 0 immediately on first match\n  -w             Match whole words only\n  -r, -R         Search directories recursively\n  -H             Always print filename prefix\n  --color=WHEN   Highlight matches (auto, always, never)\n  --help         Show this help"
        }
        "tee" => {
            "Usage: tee [-a] [FILE...]\n\nCopy standard input to each FILE and standard output.\n\nOptions:\n  -a             Append to the given FILEs, do not overwrite\n  -h, --help     Show this help"
        }
        "seq" => {
            "Usage: seq [FIRST [INCREMENT]] LAST\n\nPrint numbers from FIRST to LAST in steps of INCREMENT.\n\nOptions:\n  -h, --help     Show this help"
        }
        "echo" => {
            "Usage: echo [-n] [STRING...]\n\nWrite arguments to standard output.\n\nOptions:\n  -n             Do not output trailing newline"
        }
        "yes" => "Usage: yes [STRING...]\n\nRepeatedly output a line with STRING (or 'y').",
        "ls" => {
            "Usage: ls [-la1hStrR] [--color=auto|always|never] [PATH...]\n\nList directory contents.\n\nOptions:\n  -a             Include entries starting with '.'\n  -l             Use a long listing format\n  -1             List one file per line\n  -h             Human-readable file sizes (with -l)\n  -S             Sort by file size, largest first\n  -t             Sort by modification time, newest first\n  -r             Reverse sort order\n  -R             List subdirectories recursively\n  --color=WHEN   Colorize output (auto, always, never)\n  --help         Show this help"
        }
        "stat" => {
            "Usage: stat FILE...\n\nDisplay file metadata (size, mode, uid/gid, mtime, links).\n\nOptions:\n  -h, --help     Show this help"
        }
        "find" => {
            "Usage: find [PATH] [-name GLOB] [-iname GLOB] [-type f|d|l] [-maxdepth N] [-mindepth N] [-size [+|-]N[ckMG]]\n\nSearch for files in a directory hierarchy.\n\nOptions:\n  -name GLOB     Match filename against glob\n  -iname GLOB    Case-insensitive filename glob\n  -type f|d|l    Filter by file, directory, or symlink\n  -maxdepth N    Descend at most N directory levels\n  -mindepth N    Do not apply tests at levels less than N\n  -size SPEC     Filter by size (e.g. +1M, -10k, 512c)\n  -h, --help     Show this help"
        }
        "fd" => {
            "Usage: fd [OPTIONS] [PATTERN] [PATH...]\n\nFast, user-friendly file finder with smart-case matching and automatic .git/target/node_modules pruning.\n\nOptions:\n  -H, --hidden          Include hidden files and directories\n  -I, --no-ignore       Do not skip .git/target/node_modules/__pycache__\n  -u, --unrestricted    Alias for -H -I\n  -i, --ignore-case     Case-insensitive search (default: smart-case)\n  -s, --case-sensitive  Case-sensitive search\n  -g, --glob            Match pattern as a glob instead of substring\n  -p, --full-path       Match pattern against full path\n  -a, --absolute-path   Print canonical absolute paths\n  -0, --print0          Separate results by NUL byte\n  -e, --extension EXT   Filter by file extension (repeatable)\n  -t, --type TYPE       Filter by type: f, d, l, x, e (repeatable)\n  -d, --max-depth N     Limit directory traversal depth\n  --min-depth N         Only show entries at depth >= N\n  -E, --exclude GLOB    Exclude matching names/paths (repeatable)\n  -S, --size SPEC       Filter by size (+1M, -10k, 512b)\n  -c, --color WHEN      Colorize output: auto, always, never\n  --max-results N       Stop after N matches (-1 for first match)\n  -h, --help            Show this help"
        }
        "ncdu" => {
            "Usage: ncdu [OPTIONS] [DIR]\n\nInteractive TUI + batch/JSON disk usage analyzer.\n\nOptions:\n  -b, --batch           Print non-interactive sorted usage table to stdout\n  --json                Emit JSON disk usage report to stdout\n  -o, --output FILE     Write JSON disk usage report to FILE\n  -x, --exclude GLOB    Exclude entries matching GLOB (repeatable)\n  -r, --read-only       Disable interactive deletion (D)\n  --apparent-bytes      Display exact byte counts instead of KiB/MiB/GiB\n  --sort KEY            Sort by size, name, or items (default: size)\n  -n, --top N           Limit batch output to top N entries\n  -h, --help            Show this help"
        }
        "cp" => {
            "Usage: cp [-r|-R|-a] SOURCE... DEST\n\nCopy files and directories.\n\nOptions:\n  -r, -R, -a     Copy directories recursively\n  -h, --help     Show this help"
        }
        "mv" => {
            "Usage: mv SOURCE DEST\n\nRename or move SOURCE to DEST.\n\nOptions:\n  -h, --help     Show this help"
        }
        "rm" => {
            "Usage: rm [-rf] FILE...\n\nRemove files or directories.\n\nOptions:\n  -r, -R         Remove directories and their contents recursively\n  -f             Ignore nonexistent files\n  -h, --help     Show this help"
        }
        "mkdir" => {
            "Usage: mkdir [-p] DIR...\n\nCreate directories.\n\nOptions:\n  -p             Make parent directories as needed\n  -h, --help     Show this help"
        }
        "chmod" => {
            "Usage: chmod OCTAL_MODE FILE...\n\nChange file mode bits (e.g. `chmod 755 script.sh`).\n\nOptions:\n  -h, --help     Show this help"
        }
        "sha256sum" => {
            "Usage: sha256sum [-c] [FILE...]\n\nCompute or check SHA-256 digests (hardware SHA-NI + parallel multi-file).\n\nOptions:\n  -c, --check    Read SHA-256 sums from FILEs and verify them\n  -h, --help     Show this help"
        }
        "md5sum" => {
            "Usage: md5sum [-c] [FILE...]\n\nCompute or check MD5 digests (parallel multi-file).\n\nOptions:\n  -c, --check    Read MD5 sums from FILEs and verify them\n  -h, --help     Show this help"
        }
        "sha1sum" => {
            "Usage: sha1sum [-c] [FILE...]\n\nCompute or check SHA-1 digests (parallel multi-file).\n\nOptions:\n  -c, --check    Read SHA-1 sums from FILEs and verify them\n  -h, --help     Show this help"
        }
        "sha512sum" => {
            "Usage: sha512sum [-c] [FILE...]\n\nCompute or check SHA-512 digests (parallel multi-file).\n\nOptions:\n  -c, --check    Read SHA-512 sums from FILEs and verify them\n  -h, --help     Show this help"
        }
        "cksum" => {
            "Usage: cksum [FILE...]\n\nPrint POSIX CRC checksum and byte count of each FILE.\n\nOptions:\n  -h, --help     Show this help"
        }
        "basename" => {
            "Usage: basename PATH [SUFFIX]\n\nStrip directory (and optional suffix) from PATH."
        }
        "dirname" => "Usage: dirname PATH\n\nStrip last component from PATH.",
        "pwd" => "Usage: pwd\n\nPrint the full filename of the current working directory.",
        "env" => "Usage: env\n\nPrint the current environment variables.",
        "true" => "Usage: true\n\nExit with a status code indicating success (0).",
        "false" => "Usage: false\n\nExit with a status code indicating failure (1).",
        "sponge" => {
            "Usage: sponge [-a] [FILE]\n\nSoak up standard input and atomically write to FILE.\n\nOptions:\n  -a             Append to FILE instead of overwriting\n  -h, --help     Show this help"
        }
        "ts" => {
            "Usage: ts [-s | -i] [FORMAT]\n\nTimestamp standard input lines.\n\nOptions:\n  -s             Print timestamps relative to start time\n  -i             Print incremental timestamps since previous line\n  FORMAT         strftime-style format (supports %.s / %.S microseconds)\n  -h, --help     Show this help"
        }
        "combine" => {
            "Usage: combine FILE1 <and|not|or|xor> FILE2\n\nCombine sets of lines from two unsorted files (mmap + FxHash).\n\nOperations:\n  and            Lines in FILE1 also present in FILE2\n  not            Lines in FILE1 not in FILE2\n  or             Concatenation of FILE1 and FILE2\n  xor            Lines in FILE1 or FILE2, but not both"
        }
        "isutf8" => {
            "Usage: isutf8 [-q] [-l] [FILE...]\n\nCheck whether files or stdin are valid UTF-8 (4x AVX2 ASCII fast path).\n\nOptions:\n  -q, --quiet    Only report status via exit code\n  -l, --list     Print only filenames containing invalid UTF-8\n  -h, --help     Show this help"
        }
        "chronic" => {
            "Usage: chronic [-e] [-v] COMMAND [ARGS...]\n\nRun COMMAND quietly unless it fails.\n\nOptions:\n  -e             Also trigger output if stderr is non-empty\n  -v             Verbose: always print stdout, stderr, and exit code\n  -h, --help     Show this help"
        }
        "ifne" => {
            "Usage: ifne [-n] COMMAND [ARGS...]\n\nRun COMMAND if standard input is not empty.\n\nOptions:\n  -n             Invert: run COMMAND if standard input IS empty\n  -h, --help     Show this help"
        }
        "pee" => {
            "Usage: pee [COMMAND...]\n\nTee standard input to multiple shell commands simultaneously."
        }
        "mispipe" => {
            "Usage: mispipe CMD1 CMD2\n\nPipe CMD1 into CMD2, returning CMD1's exit status."
        }
        "errno" => {
            "Usage: errno [-l | -s WORD | CODE|NAME...]\n\nLook up Linux POSIX errno codes, names, and descriptions.\n\nOptions:\n  -l, --list     List all errno values\n  -s, --search   Search descriptions for WORD\n  -h, --help     Show this help"
        }
        "parallel" => {
            "Usage: parallel [-j N] COMMAND [ARGS...] -- ITEM1 ITEM2 ...\n\nRun COMMAND across items in parallel.\n\nOptions:\n  -j N           Maximum concurrent jobs (default: CPU cores)\n  -h, --help     Show this help"
        }
        "which" => {
            "Usage: which [-a] [-s] COMMAND...\n\nLocate executable files in PATH.\n\nOptions:\n  -a, --all      Print all matching executables in PATH\n  -s             Silent; return 0 iff all commands are found\n  -h, --help     Show this help"
        }
        "kill" => {
            "Usage: kill [-s SIG | -SIG] PID... | kill -l [SIG]\n\nSend POSIX signals to processes.\n\nOptions:\n  -s SIG         Signal name or number (default: TERM)\n  -l [SIG]       List signal names or translate name <-> number\n  -h, --help     Show this help"
        }
        "hex" | "xxd" => {
            "Usage: xxd [-p] [-r] [-u] [-c COLS] [-g GROUP] [-l LEN] [-s SEEK] [FILE]\n\nMake a hex dump or reverse hex back to binary.\n\nOptions:\n  -p, -ps        Plain continuous hex dump\n  -r             Reverse operation: convert hex dump back to binary\n  -u             Use uppercase hex letters\n  -c COLS        Bytes per line (default: 16)\n  -g GROUP       Bytes per group (default: 2)\n  -l LEN         Stop after LEN bytes\n  -s SEEK        Start at byte offset SEEK\n  -h, --help     Show this help"
        }
        "file" => {
            "Usage: file [-b] [-i] [-L] FILE...\n\nDetermine file type via magic bytes & AVX2 UTF-8 inspection.\n\nOptions:\n  -b, --brief    Do not prepend filenames\n  -i, --mime     Output MIME type strings\n  -L             Follow symlinks\n  -h, --help     Show this help"
        }
        "ps" => {
            "Usage: ps [-e|-A|aux|-f] [-p PID,...] [-u USER] [-o COLS] [--sort=-rss] [--no-headers]\n\nReport snapshot of running processes from /proc.\n\nOptions:\n  -e, -A         Select all processes\n  aux, -f        Full format with USER, PID, RSS, STAT, COMMAND\n  -p PIDS        Filter by comma-separated PIDs\n  -u USER        Filter by username or UID\n  -o COLS        Custom comma-separated columns (pid,user,rss,stat,comm,cmd)\n  --sort=KEY     Sort by pid, rss, -rss, user, cmd\n  --no-headers   Omit header line\n  -h, --help     Show this help"
        }
        "base64" => {
            "Usage: base64 [-d] [-i] [-w COLS] [--url] [FILE]\n\nBase64 encode or decode data (parallel 8-thread mmap codec).\n\nOptions:\n  -d, --decode   Decode data\n  -w, --wrap=N   Wrap encoded lines after N cols (default 76; 0 disables)\n  -i             Ignore non-alphabet characters when decoding\n  --url          Use URL-safe alphabet (-_)\n  -h, --help     Show this help"
        }
        "base32" => {
            "Usage: base32 [-d] [-i] [-w COLS] [--hex] [FILE]\n\nBase32 encode or decode data (parallel 8-thread mmap codec).\n\nOptions:\n  -d, --decode   Decode data\n  -w, --wrap=N   Wrap encoded lines after N cols (default 76; 0 disables)\n  -i             Ignore non-alphabet characters when decoding\n  --hex          Use RFC 4648 extended hex alphabet\n  -h, --help     Show this help"
        }
        "base58" => {
            "Usage: base58 [-d] [-w COLS] [FILE]\n\nBase58 encode or decode data (Bitcoin/Solana/IPFS alphabet).\n\nOptions:\n  -d, --decode   Decode Base58 data\n  -w, --wrap=N   Wrap encoded lines after N cols (default 0)\n  -h, --help     Show this help"
        }
        "dig" => {
            "Usage: dig [@SERVER] [-p PORT] [-t TYPE] [-x IPV4] [+short] [+tcp] [+noall +answer] DOMAIN [TYPE]\n\nZero-dependency RFC 1035 DNS lookup client.\n\nOptions:\n  @SERVER        DNS server IP or hostname (default: /etc/resolv.conf)\n  -t TYPE        Record type: A, AAAA, CNAME, MX, TXT, NS, SOA, PTR, SRV, CAA\n  -x IPV4        Reverse PTR lookup for IPv4 address\n  -p PORT        Server port (default: 53)\n  +short         Print only answer values\n  +tcp           Use TCP instead of UDP\n  +noall +answer Print only answer records\n  -h, --help     Show this help"
        }
        "tr" => {
            "Usage: tr [-d] [-s] [-c|-C] SET1 [SET2]\n\nTranslate, squeeze, or delete characters from stdin (256-byte LUT).\n\nOptions:\n  -d             Delete characters in SET1\n  -s             Squeeze repeated characters\n  -c, -C         Use complement of SET1\n  -h, --help     Show this help"
        }
        "tac" => {
            "Usage: tac [-b] [-s SEP] [FILE...]\n\nConcatenate and print files in reverse (mmap + AVX2 reverse scan).\n\nOptions:\n  -s SEP         Use SEP as separator instead of newline\n  -b             Attach separator before instead of after\n  -h, --help     Show this help"
        }
        "xargs" => {
            "Usage: xargs [-0] [-d DELIM] [-n MAX] [-L LINES] [-P PROCS] [-I REPL] [-a FILE] [-r] [-t] [CMD [ARGS...]]\n\nBuild and execute command lines from stdin (zero-thread waitpid pool).\n\nOptions:\n  -0, --null     Input items terminated by NUL byte\n  -d DELIM       Custom delimiter character\n  -n MAX         Max arguments per command invocation\n  -L LINES       Max input lines per command invocation\n  -P PROCS       Run up to PROCS commands in parallel (0 = all cores)\n  -I REPL        Replace occurrences of REPL with each input line\n  -a FILE        Read items from FILE instead of stdin\n  -r             Do not run command if input is empty\n  -t             Print command line to stderr before executing\n  -h, --help     Show this help"
        }
        "du" => {
            "Usage: du [-shabck] [-d DEPTH | --max-depth=DEPTH] [PATH...]\n\nEstimate file space usage (with hardlink inode deduplication).\n\nOptions:\n  -s             Display only a total for each argument\n  -h             Print sizes in human-readable format (K/M/G/T)\n  -a             Write counts for all files, not just directories\n  -b             Print apparent sizes in bytes\n  -c             Produce a grand total\n  -d, --max-depth=N  Print total only for directories <= N levels deep\n  --help         Show this help"
        }
        "sleep" => {
            "Usage: sleep DURATION...\n\nPause for the sum of DURATIONs (supports floats & ms/s/m/h/d suffixes).\n\nExamples:\n  sleep 0.5\n  sleep 1m 30s"
        }
        "touch" => {
            "Usage: touch [-c] [-a] [-m] [-r REF] FILE...\n\nCreate empty files or update access/modification timestamps.\n\nOptions:\n  -c             Do not create missing files\n  -a             Change only access time\n  -m             Change only modification time\n  -r REF         Use REF file's modification time\n  -h, --help     Show this help"
        }
        "ln" => {
            "Usage: ln [-s] [-f] [-v] [-n] TARGET LINK_NAME\n\nMake hard or symbolic links between files.\n\nOptions:\n  -s             Make symbolic links instead of hard links\n  -f             Remove existing destination files\n  -v             Print name of each linked file\n  -n             Treat symlink destination to dir as normal file\n  -h, --help     Show this help"
        }
        "realpath" => {
            "Usage: realpath [-e|-m] [-s] [-z] [--relative-to=DIR] PATH...\n\nPrint the resolved canonical path.\n\nOptions:\n  -e             All components must exist\n  -m             Allow missing components\n  -s             Do not expand symlinks (lexical normalization)\n  -z             End output lines with NUL instead of newline\n  --relative-to=DIR  Print path relative to DIR\n  -h, --help     Show this help"
        }
        "date" => {
            "Usage: date [-u] [-I[seconds]] [-R] [-d @EPOCH] [+FORMAT]\n\nDisplay current UTC/epoch date and time.\n\nOptions:\n  -u             UTC time (default in static musl)\n  -I             ISO-8601 date (`-Is` / `-Iseconds` for full timestamp)\n  -R             RFC-2822 / RFC-3339 format\n  -d @EPOCH      Display time described by Unix epoch seconds\n  +FORMAT        strftime-style format (%Y %m %d %H %M %S %s %F %T %Z)\n  -h, --help     Show this help"
        }
        "uname" => {
            "Usage: uname [-asnrvmo]\n\nPrint system information via uname(2).\n\nOptions:\n  -a             Print all information\n  -s             Kernel name\n  -n             Network node hostname\n  -r             Kernel release\n  -v             Kernel version\n  -m             Machine hardware architecture\n  -o             Operating system\n  -h, --help     Show this help"
        }
        "df" => {
            "Usage: df [-h] [-T] [PATH...]\n\nReport filesystem disk space usage via /proc/mounts + statvfs(2).\n\nOptions:\n  -h             Print sizes in human-readable format\n  -T             Print filesystem type column\n  --help         Show this help"
        }
        "id" => {
            "Usage: id [-u|-g|-n]\n\nPrint real user and group IDs and names.\n\nOptions:\n  -u             Print user ID only\n  -g             Print group ID only\n  -n             Print name instead of numeric ID (with -u/-g)\n  -h, --help     Show this help"
        }
        "whoami" => "Usage: whoami\n\nPrint effective username.",
        "hostname" => {
            "Usage: hostname [-s]\n\nShow system hostname.\n\nOptions:\n  -s             Short host name (up to first '.')\n  -h, --help     Show this help"
        }
        "nproc" => "Usage: nproc\n\nPrint the number of available processing units.",
        "uptime" => {
            "Usage: uptime [-p|-s]\n\nTell how long the system has been running and load averages (/proc/uptime, /proc/loadavg).\n\nOptions:\n  -p             Show uptime in pretty format\n  -h, --help     Show this help"
        }
        "readlink" => {
            "Usage: readlink [-f|-e|-m] [-n] FILE...\n\nPrint resolved symlink target or canonical filename.\n\nOptions:\n  -f, -e, -m     Canonicalize path\n  -n             Do not output trailing newline\n  -h, --help     Show this help"
        }
        "mktemp" => {
            "Usage: mktemp [-d] [-p DIR] [TEMPLATE]\n\nCreate a temporary file or directory safely.\n\nOptions:\n  -d             Create a directory instead of a file\n  -p DIR         Create inside DIR (default: $TMPDIR or /tmp)\n  -h, --help     Show this help"
        }
        "timeout" => {
            "Usage: timeout [-s SIG] [-k DUR] DURATION COMMAND [ARGS...]\n\nRun COMMAND with a time limit (exit 124 on timeout).\n\nOptions:\n  -s SIG         Signal to send on timeout (default: TERM)\n  -k DUR         Send KILL if still running DUR after initial signal\n  -h, --help     Show this help"
        }
        "watch" => {
            "Usage: watch [-n SECS] [-t] [-c N] COMMAND [ARGS...]\n\nExecute COMMAND periodically.\n\nOptions:\n  -n SECS        Interval in seconds (default: 2.0)\n  -t             Turn off header\n  -c N           Stop after N iterations (default: infinite)\n  -h, --help     Show this help"
        }
        "strings" => {
            "Usage: strings [-n MIN] [-t o|d|x] [FILE...]\n\nPrint sequences of printable characters in files (AVX2 fast path).\n\nOptions:\n  -n MIN         Minimum string length (default: 4)\n  -t FORMAT      Print byte offset in octal (o), decimal (d), or hex (x)\n  -h, --help     Show this help"
        }
        "diff" => {
            "Usage: diff [-u] [-q] [-i] FILE1 FILE2\n\nCompare two files line by line.\n\nOptions:\n  -u             Output unified diff format (default)\n  -q             Report only when files differ\n  -i             Ignore case differences\n  -h, --help     Show this help"
        }
        "tree" => {
            "Usage: tree [-a] [-d] [-h] [-L LEVEL] [DIR]\n\nList contents of directories in a tree-like format.\n\nOptions:\n  -a             Show hidden files\n  -d             List directories only\n  -h             Print human-readable sizes\n  -L LEVEL       Descend only LEVEL directories deep\n  --help         Show this help"
        }
        "shuf" => {
            "Usage: shuf [-n COUNT] [-i LO-HI] [-e ARG...] [FILE]\n\nGenerate random permutations (fast Fisher-Yates).\n\nOptions:\n  -n COUNT       Output at most COUNT lines\n  -i LO-HI       Treat each integer LO through HI as an input line\n  -e             Treat each argument as an input line\n  -h, --help     Show this help"
        }
        "rev" => {
            "Usage: rev [FILE...]\n\nReverse lines characterwise.\n\nOptions:\n  -h, --help     Show this help"
        }
        "nl" => {
            "Usage: nl [-b a|t] [-s SEP] [-w WIDTH] [FILE...]\n\nNumber lines of files.\n\nOptions:\n  -b a|t         Number all lines (a) or non-empty lines (t, default)\n  -s SEP         Separator after number (default: TAB)\n  -w WIDTH       Column width for line numbers (default: 6)\n  -h, --help     Show this help"
        }
        "paste" => {
            "Usage: paste [-d DELIM] [-s] [FILE...]\n\nMerge lines of files side by side.\n\nOptions:\n  -d DELIM       Reuse characters from DELIM instead of TAB\n  -s             Paste one file at a time (serial)\n  -h, --help     Show this help"
        }
        "comm" => {
            "Usage: comm [-1] [-2] [-3] FILE1 FILE2\n\nCompare two sorted files line by line.\n\nOptions:\n  -1             Suppress column 1 (lines unique to FILE1)\n  -2             Suppress column 2 (lines unique to FILE2)\n  -3             Suppress column 3 (lines common to both)\n  -h, --help     Show this help"
        }
        "split" => {
            "Usage: split [-l LINES | -b BYTES] [-d] [FILE [PREFIX]]\n\nSplit a file into pieces (default 1000 lines, prefix 'x').\n\nOptions:\n  -l LINES       Put LINES lines per output file\n  -b BYTES       Put BYTES bytes per output file (supports K/M/G)\n  -d             Use numeric suffixes (00, 01, ...)\n  -h, --help     Show this help"
        }
        "nc" => {
            "Usage: nc [-l] [-u] [-z] [-w SECS] [HOST] PORT\n\nArbitrary TCP and UDP connections and listens.\n\nOptions:\n  -l             Listen mode for inbound connections\n  -u             Use UDP instead of TCP\n  -z             Zero-I/O mode (port scan / connect probe)\n  -w SECS        Connect/read timeout in seconds (default: 5)\n  -h, --help     Show this help"
        }
        "curl" => {
            "Usage: curl [-s] [-i] [-I] [-L] [-f] [-X METHOD] [-H 'K: V'] [-d DATA] [-o FILE] [-w FMT] URL\n\nTransfer data over HTTP/HTTPS (pure-Rust rustls TLS, zero external deps).\n\nOptions:\n  -s, --silent   Silent mode\n  -i, --include  Include response headers in output\n  -I, --head     Fetch headers only (HEAD request)\n  -L, --location Follow 3xx redirects (up to 10 hops)\n  -f, --fail     Fail with exit code 22 on HTTP >= 400\n  -X METHOD      Specify HTTP request method (GET/POST/PUT/DELETE/PATCH)\n  -H HEADER      Pass custom header to server (repeatable)\n  -d DATA        Send request body (implies POST if -X omitted)\n  -o FILE        Write output to FILE instead of stdout\n  -w FORMAT      Write-out format (supports %{http_code}, %{size_download})\n  -h, --help     Show this help"
        }
        "jq" => {
            "Usage: jq [-rcCMnsReSja] [--tab] [--arg K V] [--argjson K J] [-f FILE] [FILTER] [FILE...]\n\nCommand-line JSON processor (zero-dep, order-preserving, streaming NDJSON).\n\nOptions:\n  -r, --raw-output         Output raw strings without JSON quotes\n  -c, --compact-output     Compact single-line JSON output\n  -C, --color-output       Force ANSI colorized JSON output\n  -M, --monochrome-output  Disable colorized JSON output\n  -n, --null-input         Use `null` as the single input value\n  -s, --slurp              Read entire input stream into a single array\n  -R, --raw-input          Read each input line as a JSON string\n  -e, --exit-status        Exit 1 if last output is false/null (4 if none)\n  -S, --sort-keys          Sort object keys alphabetically\n  -j, --join-output        Like -r without trailing newlines\n  -a, --ascii-output       Escape non-ASCII characters as \\uXXXX\n  --tab                    Indent with tabs instead of 2 spaces\n  --arg NAME VAL           Bind $NAME to string VAL\n  --argjson NAME JSON      Bind $NAME to parsed JSON value\n  --rawfile NAME FILE      Bind $NAME to raw file contents\n  --slurpfile NAME FILE    Bind $NAME to array of JSON values from FILE\n  -f, --from-file FILE     Read filter expression from FILE\n  -h, --help               Show this help"
        }
        "gzip" => {
            "Usage: gzip [-d] [-c] [-k] [-f] [-1..-9] [FILE...]\n\nCompress or decompress files (pure-Rust RFC 1952 DEFLATE/gzip).\n\nOptions:\n  -d, --decompress  Decompress input\n  -c, --stdout      Write output to standard output\n  -k, --keep        Keep original input files\n  -f, --force       Overwrite existing output files\n  -h, --help        Show this help"
        }
        "gunzip" => {
            "Usage: gunzip [-c] [-k] [-f] [FILE...]\n\nDecompress .gz files (equivalent to `gzip -d`).\n\nOptions:\n  -c, --stdout      Write output to standard output\n  -k, --keep        Keep original .gz files\n  -f, --force       Overwrite existing output files\n  -h, --help        Show this help"
        }
        "zcat" => {
            "Usage: zcat [FILE...]\n\nDecompress .gz files to standard output (equivalent to `gzip -dc`).\n\nOptions:\n  -h, --help        Show this help"
        }
        "tar" => {
            "Usage: tar [-c|-x|-t] [-z] [-v] [-f ARCHIVE] [-C DIR] [--strip-components=N] [FILE...]\n\nCreate, list, or extract POSIX ustar/PAX archives (auto-detects gzip).\n\nOptions:\n  -c                Create a new archive\n  -x                Extract files from an archive\n  -t                List the contents of an archive\n  -z                Filter archive through gzip\n  -v                Verbosely list files processed\n  -f ARCHIVE        Use archive file (or '-' for stdin/stdout)\n  -C DIR            Change to directory DIR before operating\n  --strip-components=N  Strip N leading path components on extract\n  -h, --help        Show this help"
        }
        "ss" => {
            "Usage: ss [-tulpan]\n\nInvestigate listening and active TCP/UDP sockets via /proc/net.\n\nOptions:\n  -t                Display TCP sockets\n  -u                Display UDP sockets\n  -l                Display only listening sockets\n  -a                Display both listening and non-listening sockets\n  -p                Show process name and PID using each socket\n  -n                Numeric ports (default)\n  -h, --help        Show this help"
        }
        "free" => {
            "Usage: free [-h|-b|-k|-m|-g]\n\nDisplay amount of free and used memory and swap (/proc/meminfo).\n\nOptions:\n  -h, --human       Show human-readable IEC units (Ki/Mi/Gi)\n  -b, --bytes       Show output in bytes\n  -k, --kibi        Show output in KiB (default)\n  -m, --mebi        Show output in MiB\n  -g, --gibi        Show output in GiB\n  --help            Show this help"
        }
        "pgrep" => {
            "Usage: pgrep [-filacxvon] [-u USER] PATTERN\n\nLook up processes based on name or command line (/proc).\n\nOptions:\n  -f                Match against full command line\n  -i                Case-insensitive match\n  -l                List process name alongside PID\n  -a                List full command line alongside PID\n  -c                Print only count of matching processes\n  -x                Require exact match\n  -v                Invert match\n  -n                Select only newest (highest PID) match\n  -o                Select only oldest (lowest PID) match\n  -u USER           Filter by username or UID\n  -h, --help        Show this help"
        }
        "pkill" => {
            "Usage: pkill [-SIG | -s SIG] [-fixvon] [-u USER] PATTERN\n\nSignal processes based on name or command line (/proc).\n\nOptions:\n  -s SIG            Signal name or number (default: TERM)\n  -f                Match against full command line\n  -i                Case-insensitive match\n  -x                Require exact match\n  -v                Invert match\n  -n                Signal only newest match\n  -o                Signal only oldest match\n  -u USER           Filter by username or UID\n  -h, --help        Show this help"
        }
        "column" => {
            "Usage: column [-t] [-s SEP] [-o OSEP] [FILE...]\n\nColumnate lists into aligned tables.\n\nOptions:\n  -t, --table       Determine column count and create an aligned table\n  -s, --separator   Input field delimiter characters\n  -o, --output-separator  Output column separator (default: two spaces)\n  -h, --help        Show this help"
        }
        "envsubst" => {
            "Usage: envsubst [SHELL-FORMAT]\n\nSubstitute environment variable references ($VAR, ${VAR}) in stdin.\n\nOptions:\n  -h, --help        Show this help"
        }
        "printf" => {
            "Usage: printf FORMAT [ARGUMENT...]\n\nFormat and print data (POSIX %s, %d, %u, %x, %X, %o, %f, %c, escapes).\n\nOptions:\n  --help            Show this help"
        }
        "sed" => {
            "Usage: sed [-n] [-i] [-E] [-e SCRIPT] [SCRIPT] [FILE...]\n\nStream editor for filtering and transforming text.\n\nOptions:\n  -n, --quiet       Suppress automatic printing of pattern space\n  -e SCRIPT         Add script expression to commands to be executed\n  -i                Edit files in place\n  -E, -r            Extended regex compatibility flag\n  -h, --help        Show this help"
        }
        "awk" => {
            "Usage: awk [-F SEP] [-v VAR=VAL] 'PROGRAM' [FILE...]\n\nPattern scanning and text processing language.\n\nOptions:\n  -F SEP            Set input field separator (FS)\n  -v VAR=VAL        Assign variable before program execution\n  -h, --help        Show this help"
        }
        "uuid" => {
            "Usage: uuid [-4 | -7] [-n COUNT] [-u]\n\nGenerate RFC 9562 UUIDv4 (random) or UUIDv7 (time-ordered) identifiers.\n\nOptions:\n  -4, --v4          Generate random UUIDv4 (default)\n  -7, --v7          Generate Unix-epoch time-ordered UUIDv7\n  -n COUNT          Generate COUNT UUIDs\n  -u, --upper       Print uppercase hex letters\n  -h, --help        Show this help"
        }
        "jwt" => {
            "Usage: jwt [TOKEN]\n\nDecode a JWT header & payload and inspect exp expiry status (reads stdin if omitted).\n\nOptions:\n  -h, --help        Show this help"
        }
        "serve" => {
            "Usage: serve [-p PORT] [-l ADDR] [-n MAX] [-q] [--log-format FMT] [--log-color MODE] [DIR]\n\nInstant zero-dependency static HTTP/1.1 file server with VitePress clean-URL support and structured access logging.\n\nOptions:\n  -p, --port PORT        Port to listen on (default: 8000)\n  -l, --listen ADDR      Bind address (default: 127.0.0.1)\n  -n, --requests N       Stop after serving N requests\n  -q, --quiet            Suppress access and startup logs\n  --log-format FMT       Access log format: pretty | logfmt | json (env: LOG_FORMAT; default: pretty on TTY, logfmt piped)\n  --log-color MODE       ANSI color mode: auto | always | never (env: LOG_COLOR / NO_COLOR)\n  -h, --help             Show this help"
        }
        "b3sum" => {
            "Usage: b3sum [-c] [-l BYTES] [FILE...]\n\nCompute or verify BLAKE3 cryptographic hashes (pure-Rust parallel Merkle tree).\n\nOptions:\n  -c, --check       Read BLAKE3 sums from FILEs and verify them\n  -l, --length N    Digest output length in bytes (default: 32)\n  -h, --help        Show this help"
        }
        "sh" => {
            "Usage: sh [-euxfnCais] [-o OPT] [-c COMMAND [ARG0 [ARGS...]] | SCRIPT [ARGS...]]\n\nPOSIX-compatible shell with interactive readline editing, Ctrl-R search, Tab completion, and standalone tekbox applet dispatch.\n\nOptions:\n  -c COMMAND        Execute COMMAND string and exit\n  -e                Exit immediately on non-zero command status (errexit)\n  -u                Treat unset variables as an error (nounset)\n  -x                Print commands before executing (xtrace)\n  -f                Disable pathname globbing (noglob)\n  -o pipefail       Pipeline returns status of rightmost failing command\n  -i                Force interactive readline mode\n  -s                Read commands from standard input\n  --help            Show this help"
        }
        "test" => {
            "Usage: test EXPRESSION\n\nEvaluate POSIX conditional expression (file, string, and integer tests).\n\nOptions:\n  -e FILE           True if FILE exists\n  -f FILE           True if FILE is a regular file\n  -d FILE           True if FILE is a directory\n  -L FILE           True if FILE is a symbolic link\n  -z STRING         True if STRING has zero length\n  -n STRING         True if STRING has non-zero length"
        }
        "[" => {
            "Usage: [ EXPRESSION ]\n\nEvaluate POSIX conditional expression (bracket form of `test`).\n\nOptions:\n  -e FILE           True if FILE exists\n  -f FILE           True if FILE is a regular file\n  -d FILE           True if FILE is a directory\n  -z STRING         True if STRING has zero length\n  -n STRING         True if STRING has non-zero length"
        }
        "expr" => {
            "Usage: expr EXPRESSION\n\nEvaluate POSIX arithmetic, comparison, boolean, and regex expressions.\n\nOptions:\n  --help            Show this help"
        }
        "clear" => {
            "Usage: clear [-x]\n\nClear the terminal screen and scrollback buffer.\n\nOptions:\n  -x                Do not clear scrollback buffer\n  -h, --help        Show this help"
        }
        "tty" => {
            "Usage: tty [-s]\n\nPrint the file name of the terminal connected to standard input.\n\nOptions:\n  -s, --silent      Print nothing; only return exit status (0 if tty, 1 otherwise)\n  -h, --help        Show this help"
        }
        "ping" => {
            "Usage: ping [-c COUNT] [-i SECS] [-W SECS] [-s SIZE] [-t TTL] [-T PORT] [-q] HOST\n\nSend ICMP Echo Requests (unprivileged DGRAM or raw ICMP) or TCP probes (-T) to a host.\n\nOptions:\n  -c COUNT          Stop after sending COUNT packets\n  -i SECS           Wait SECS seconds between packets (default: 1.0)\n  -W SECS           Timeout per reply in seconds (default: 2.0)\n  -s SIZE           Payload size in bytes (default: 56)\n  -t TTL            Set IP Time-To-Live\n  -T PORT           Use TCP connect ping to PORT (works when ICMP is blocked)\n  -q                Quiet output (summary only)\n  -h, --help        Show this help"
        }
        "route" => {
            "Usage: route [-n] [-6] [add|del TARGET [gw GW] [netmask MASK] [dev IFACE]]\n\nDisplay or manipulate the Linux kernel IP routing table (/proc/net/route).\n\nOptions:\n  -n                Show numerical IP addresses instead of symbolic names\n  -6                Show IPv6 routing table (/proc/net/ipv6_route)\n  -h, --help        Show this help"
        }
        "ip" => {
            "Usage: ip [-4|-6] [-br] [-j] {addr|link|route|neigh} [show|set|add|del ...]\n\nInspect and configure Linux network interfaces, addresses, routes, and neighbors (AF_NETLINK).\n\nOptions:\n  -4                Show IPv4 addresses only\n  -6                Show IPv6 addresses only\n  -br, -brief       Print concise tabular output\n  -j, -json         Output structured JSON (pairs with `tekbox jq`)\n  -h, --help        Show this help"
        }
        "arp" => {
            "Usage: arp [-n] [-a] [-i IFACE]\n\nDisplay the kernel ARP neighbor cache (/proc/net/arp).\n\nOptions:\n  -n                Show numerical addresses\n  -a                Use BSD-style output format\n  -i IFACE          Filter entries to interface IFACE\n  -h, --help        Show this help"
        }
        "traceroute" => {
            "Usage: traceroute [-m MAX_HOPS] [-q PROBES] [-w SECS] [-p PORT] [-n] HOST\n\nTrace the network route to HOST using unprivileged Linux UDP + IP_RECVERR.\n\nOptions:\n  -m MAX_HOPS       Maximum number of hops (default: 30)\n  -q PROBES         Number of probes per hop (default: 3)\n  -w SECS           Wait time per probe in seconds (default: 2.0)\n  -p PORT           Base destination UDP port (default: 33434)\n  -n                Do not resolve hop IP addresses\n  -h, --help        Show this help"
        }
        "netstat" => {
            "Usage: netstat [-tulpanr]\n\nDisplay active TCP/UDP sockets or kernel routing table (/proc/net).\n\nOptions:\n  -t                Display TCP sockets\n  -u                Display UDP sockets\n  -l                Display only listening sockets\n  -a                Display both listening and non-listening sockets\n  -p                Show PID/program name for each socket\n  -n                Numeric addresses and ports\n  -r                Display the kernel routing table\n  -h, --help        Show this help"
        }
        "dd" => {
            "Usage: dd [if=FILE] [of=FILE] [bs=N] [ibs=N] [obs=N] [count=N] [skip=N] [seek=N] [conv=LIST] [status=none]\n\nCopy and convert raw data blocks.\n\nOptions:\n  --help            Show this help"
        }
        "mount" => {
            "Usage: mount [-t TYPE] [-o OPTS] [--bind] [-r] [SOURCE TARGET]\n\nList active mounts (/proc/mounts) or mount a Linux filesystem via mount(2).\n\nOptions:\n  -t TYPE           Filter or specify filesystem type\n  -o OPTS           Comma-separated mount options (ro, nosuid, nodev, noexec, remount, bind)\n  -B, --bind        Bind-mount SOURCE onto TARGET\n  -r                Mount filesystem read-only\n  -h, --help        Show this help"
        }
        "umount" => {
            "Usage: umount [-f] [-l] TARGET...\n\nUnmount Linux filesystems via umount2(2).\n\nOptions:\n  -f                Force unmount\n  -l                Lazy detach unmount\n  -h, --help        Show this help"
        }
        "lsof" => {
            "Usage: lsof [-p PID] [-i [:PORT]] [-u USER] [-t] [PATH_SUBSTR]\n\nList open files, pipes, and TCP/UDP sockets across /proc/<pid>/fd.\n\nOptions:\n  -p PID            Filter to a specific process ID\n  -i [:PORT]        List open network sockets (optionally matching :PORT)\n  -u USER           Filter by username or UID\n  -t                Terse output (matching PIDs only)\n  -h, --help        Show this help"
        }
        "top" => {
            "Usage: top [-b] [-n ITER] [-d SECS]\n\nDisplay live interactive (or batch) CPU, memory, and process telemetry from /proc.\n\nOptions:\n  -b                Batch mode (non-interactive stdout output)\n  -n ITER           Exit after ITER refreshes\n  -d SECS           Delay between updates in seconds (default: 1.5)\n  -h, --help        Show this help"
        }
        "chown" => {
            "Usage: chown [-R] [-h] OWNER[:GROUP] FILE...\n\nChange file owner and group.\n\nOptions:\n  -R                Operate on files and directories recursively\n  -h                Affect symbolic links instead of referenced files\n  --help            Show this help"
        }
        "rmdir" => {
            "Usage: rmdir [-p] [--ignore-fail-on-non-empty] DIR...\n\nRemove empty directories.\n\nOptions:\n  -p, --parents     Remove DIR and its empty ancestor directories\n  --ignore-fail-on-non-empty  Ignore failures caused solely by non-empty directories\n  -h, --help        Show this help"
        }
        "cmp" => {
            "Usage: cmp [-s] [-l] [-n LIMIT] FILE1 FILE2\n\nCompare two files byte by byte.\n\nOptions:\n  -s, --silent      Suppress output; exit 0 if identical, 1 if different\n  -l, --verbose     Output byte number and differing octal byte values\n  -n LIMIT          Compare at most LIMIT bytes\n  -h, --help        Show this help"
        }
        "sysctl" => {
            "Usage: sysctl [-a] [-n] [-w] [KEY | KEY=VALUE]...\n\nRead or modify Linux kernel parameters under /proc/sys.\n\nOptions:\n  -a, --all         Display all readable kernel parameters\n  -n, --values      Print values without key names\n  -w                Write parameter value\n  -h, --help        Show this help"
        }
        "dmesg" => {
            "Usage: dmesg [-c]\n\nPrint the Linux kernel ring buffer.\n\nOptions:\n  -c, --read-clear  Clear the ring buffer after printing\n  -h, --help        Show this help"
        }
        "chroot" => {
            "Usage: chroot NEWROOT [COMMAND [ARGS...]]\n\nRun COMMAND with root directory set to NEWROOT.\n\nOptions:\n  -h, --help        Show this help"
        }
        "nohup" => {
            "Usage: nohup COMMAND [ARGS...]\n\nRun COMMAND immune to SIGHUP, redirecting TTY output to nohup.out.\n\nOptions:\n  -h, --help        Show this help"
        }
        "od" => {
            "Usage: od [-A o|d|x|n] [-t TYPE] [-x|-b|-c] [-j SKIP] [-N BYTES] [FILE...]\n\nDump files in octal, hexadecimal, decimal, or character format.\n\nOptions:\n  -A RADIX          Address offset radix: o (octal), d (dec), x (hex), n (none)\n  -t TYPE           Output format: o1, o2, x1, x2, x4, d4, u1, c\n  -x                Select 2-byte hexadecimal units (same as -t x2)\n  -b                Select octal bytes (same as -t o1)\n  -c                Select printable characters / escapes (same as -t c)\n  -j SKIP           Skip SKIP input bytes\n  -N BYTES          Limit dump to BYTES input bytes\n  -h, --help        Show this help"
        }
        _ => return format!("tekbox: no help available for `{name}` (try `tekbox --list`)\n"),
    };
    format!("{body}\n")
}

/// Extract `(flag_token, description)` pairs directly from an applet's `Options:` section so
/// shell completions always stay 100% in sync with `applet_help(name)` (single source of truth).
fn extract_applet_flags(name: &str) -> Vec<(String, String)> {
    let help = applet_help(name);
    let mut in_opts = false;
    let mut flags = Vec::new();
    for line in help.lines() {
        let trimmed = line.trim();
        if trimmed == "Options:" {
            in_opts = true;
            continue;
        }
        if in_opts {
            if trimmed.is_empty() || (!line.starts_with(' ') && trimmed.ends_with(':')) {
                in_opts = false;
                continue;
            }
            // Split "  -r, --raw-output    Description..." at first run of >= 2 spaces
            let body = line.trim_start();
            let (spec, desc) = if let Some(pos) = body.find("  ") {
                (&body[..pos], body[pos..].trim())
            } else {
                (body, "")
            };
            for raw_tok in spec.split([',', '|']) {
                let tok = raw_tok.trim();
                let flag = tok.split_whitespace().next().unwrap_or("");
                if flag.starts_with('-') || flag.starts_with('+') {
                    let clean = if let Some(eq) = flag.find('=') {
                        &flag[..=eq]
                    } else {
                        flag
                    };
                    if !clean.is_empty()
                        && !flags.iter().any(|(f, _): &(String, String)| f == clean)
                    {
                        flags.push((clean.to_string(), desc.to_string()));
                    }
                }
            }
        }
    }
    if flags.is_empty() {
        flags.push(("--help".to_string(), "Show this help".to_string()));
    }
    flags
}

/// Generate rich per-applet shell completions (`bash`, `zsh`, `fish`) with real per-applet flags,
/// `tekbox help <applet>` completion, `--install` directory completion, and file fallback.
#[must_use]
pub fn generate_tekbox_completions(shell: &str, applets_csv: &str) -> String {
    let applets: Vec<&str> = applets_csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let all_space = applets.join(" ");

    match shell {
        "bash" => {
            let mut s = String::with_capacity(16 * 1024);
            s.push_str("# bash completion for tekbox (125 applets with per-applet flags)\n");
            s.push_str("_tekbox_completions() {\n");
            s.push_str("    local cur prev cmd\n");
            s.push_str("    cur=\"${COMP_WORDS[COMP_CWORD]}\"\n");
            s.push_str("    prev=\"${COMP_WORDS[COMP_CWORD-1]}\"\n");
            s.push_str("    case \"$prev\" in\n");
            s.push_str("        --completions)\n");
            s.push_str("            COMPREPLY=( $(compgen -W \"bash zsh fish\" -- \"$cur\") )\n");
            s.push_str("            return 0 ;;\n");
            s.push_str("        --install)\n");
            s.push_str("            COMPREPLY=( $(compgen -d -- \"$cur\") )\n");
            s.push_str("            return 0 ;;\n");
            s.push_str("    esac\n");
            s.push_str("    if [[ $COMP_CWORD -eq 1 ]]; then\n");
            s.push_str(&format!(
                "        COMPREPLY=( $(compgen -W \"-l --list --install --completions --manpage -h --help -V --version help {all_space}\" -- \"$cur\") )\n"
            ));
            s.push_str("        return 0\n");
            s.push_str("    fi\n");
            s.push_str("    cmd=\"${COMP_WORDS[1]}\"\n");
            s.push_str("    if [[ \"$cmd\" == \"help\" ]]; then\n");
            s.push_str(&format!(
                "        COMPREPLY=( $(compgen -W \"{all_space}\" -- \"$cur\") )\n"
            ));
            s.push_str("        return 0\n");
            s.push_str("    fi\n");
            s.push_str("    if [[ \"$cur\" == -* || \"$cur\" == +* ]]; then\n");
            s.push_str("        case \"$cmd\" in\n");
            for name in &applets {
                let flags: Vec<String> = extract_applet_flags(name)
                    .into_iter()
                    .map(|(f, _)| f)
                    .collect();
                s.push_str(&format!(
                    "            '{name}') COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") ); return 0 ;;\n",
                    flags.join(" ")
                ));
            }
            s.push_str("        esac\n");
            s.push_str("    fi\n");
            s.push_str("    COMPREPLY=( $(compgen -f -- \"$cur\") )\n");
            s.push_str("}\n");
            s.push_str("complete -o default -F _tekbox_completions tekbox\n");
            s
        }
        "zsh" => {
            let mut s = String::with_capacity(20 * 1024);
            s.push_str("#compdef tekbox\n\n_tekbox() {\n");
            s.push_str("    local -a commands\n    commands=(\n");
            s.push_str("        'help:Display detailed usage and flags for any applet'\n");
            for name in &applets {
                let first_desc = applet_help(name)
                    .lines()
                    .nth(2)
                    .unwrap_or(name)
                    .replace('\'', "");
                s.push_str(&format!("        '{name}:{first_desc}'\n"));
            }
            s.push_str("    )\n");
            s.push_str("    if (( CURRENT == 2 )); then\n");
            s.push_str("        _arguments \\\n");
            s.push_str("            '-l[List all 125 available applets]' \\\n");
            s.push_str("            '--list[List all 125 available applets]' \\\n");
            s.push_str(
                "            '--install[Install BusyBox symlinks into DIR]:dir:_directories' \\\n",
            );
            s.push_str("            '--completions[Generate shell completions]:shell:(bash zsh fish)' \\\n");
            s.push_str("            '--manpage[Print roff manpage]' \\\n");
            s.push_str("            '-h[Print help]' '--help[Print help]' '-V[Print version]' '--version[Print version]' \\\n");
            s.push_str("            '1:command:->cmds'\n");
            s.push_str("        [[ $state == cmds ]] && _describe 'applet' commands\n");
            s.push_str("        return\n    fi\n");
            s.push_str("    case \"${words[2]}\" in\n");
            s.push_str("        help) _describe 'applet' commands ;;\n");
            for name in &applets {
                let opts = extract_applet_flags(name);
                let args_spec: Vec<String> = opts
                    .into_iter()
                    .map(|(f, d)| {
                        let clean_d = d.replace('\'', "").replace('[', "(").replace(']', ")");
                        format!("'{f}[{clean_d}]'")
                    })
                    .collect();
                s.push_str(&format!(
                    "        '{name}') _arguments {} '*:file:_files' ;;\n",
                    args_spec.join(" ")
                ));
            }
            s.push_str("        *) _files ;;\n    esac\n}\ncompdef _tekbox tekbox\n");
            s
        }
        "fish" => {
            let mut s = String::with_capacity(24 * 1024);
            s.push_str("# fish completions for tekbox (125 applets with per-applet flags)\n");
            s.push_str("complete -c tekbox -n '__fish_use_subcommand' -s l -l list -d 'List all 125 applets'\n");
            s.push_str("complete -c tekbox -n '__fish_use_subcommand' -l install -r -a '(__fish_complete_directories)' -d 'Install symlinks into DIR'\n");
            s.push_str("complete -c tekbox -n '__fish_use_subcommand' -l completions -r -f -a 'bash zsh fish' -d 'Generate shell completions'\n");
            s.push_str("complete -c tekbox -n '__fish_use_subcommand' -l manpage -d 'Print roff manpage'\n");
            s.push_str("complete -c tekbox -n '__fish_use_subcommand' -f -a 'help' -d 'Show detailed help for any applet'\n");
            s.push_str(&format!(
                "complete -c tekbox -n '__fish_seen_subcommand_from help' -f -a '{all_space}'\n"
            ));
            for name in &applets {
                let first_desc = applet_help(name)
                    .lines()
                    .nth(2)
                    .unwrap_or(name)
                    .replace('\'', "");
                s.push_str(&format!(
                    "complete -c tekbox -n '__fish_use_subcommand' -f -a '{name}' -d '{first_desc}'\n"
                ));
                for (flag, desc) in extract_applet_flags(name) {
                    let clean_d = desc.replace('\'', "");
                    if let Some(long) = flag.strip_prefix("--") {
                        let long_clean = long.trim_end_matches('=');
                        s.push_str(&format!(
                            "complete -c tekbox -n '__fish_seen_subcommand_from {name}' -l '{long_clean}' -d '{clean_d}'\n"
                        ));
                    } else if let Some(short) = flag.strip_prefix('-')
                        && short.len() == 1
                    {
                        s.push_str(&format!(
                            "complete -c tekbox -n '__fish_seen_subcommand_from {name}' -s '{short}' -d '{clean_d}'\n"
                        ));
                    }
                }
            }
            s
        }
        other => format!("# unsupported completion shell `{other}` (use bash, zsh, or fish)\n"),
    }
}
