import base64, hashlib, pathlib, re, sys, time

args = [a for a in sys.argv[1:] if not a.startswith("--")]
FILE = pathlib.Path(args[0] if args else "ticketing-tool.html")
WATCH = "--watch" in sys.argv


def update() -> None:
    raw = FILE.read_bytes().decode("utf-8")
    a, b = raw.rfind("<script>"), raw.rfind("</script>")
    if a == -1 or b == -1:
        print("Inline <script> not found")
        return
    js = raw[a + 8:b].replace("\r\n", "\n").replace("\r", "\n")   # browsers normalise newlines
    h = base64.b64encode(hashlib.sha256(js.encode("utf-8")).digest()).decode()
    pattern = r"(script-src\s+(?:&#x27;|')sha256-)[^&'\s]+((?:&#x27;|'))"
    new, n = re.subn(pattern, lambda m: m.group(1) + h + m.group(2), raw, count=1)
    if n == 0:
        print("CSP script-src sha256 not found in meta tag")
    elif new != raw:
        FILE.write_bytes(new.encode("utf-8"))
        print(time.strftime("%H:%M:%S"), "CSP hash updated:", h)
    else:
        print(time.strftime("%H:%M:%S"), "CSP hash already correct:", h)


if WATCH:
    print("Watching", FILE, "(Ctrl+C to stop)")
    last = 0.0
    while True:
        try:
            m = FILE.stat().st_mtime
            if m != last:
                update()
                last = FILE.stat().st_mtime   # ignore our own write
        except FileNotFoundError:
            pass
        time.sleep(0.7)
else:
    update()