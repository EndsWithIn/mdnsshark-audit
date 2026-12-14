import csv, io, json, glob, os

out = {}
for path in sorted(glob.glob("compass-*.csv")):
    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(io.StringIO(f.read())))
    if not rows:
        continue
    accs = [float(r["accuracy_deg"]) for r in rows]
    hs = [float(r["heading_deg"]) for r in rows]
    un = [hs[0]]
    for h in hs[1:]:
        p = un[-1]
        while h - p > 180:
            h -= 360
        while h - p < -180:
            h += 360
        un.append(h)
    t0 = int(rows[0]["time_ms"]); t1 = int(rows[-1]["time_ms"])
    out[os.path.basename(path)] = {
        "rows": len(rows),
        "seconds": round((t1 - t0) / 1000, 1),
        "acc_min": round(min(accs), 1),
        "acc_max": round(max(accs), 1),
        "acc_distinct": len({round(a, 1) for a in accs}),
        "net_deg": round(un[-1] - un[0], 1),
        "turns": round((un[-1] - un[0]) / 360, 2),
    }
print(json.dumps(out, indent=2))
