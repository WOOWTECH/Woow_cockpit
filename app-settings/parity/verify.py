"""Compare reviewed definitions with candidate source. Never read installed settings."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import definitions as defs


def load(path):
    def unique(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError("duplicate JSON property")
        return dict(pairs)
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def fingerprint(field):
    data = json.dumps(field, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(data.encode()).hexdigest()


def require(test, subject):
    if not test:
        raise ValueError(subject)


def keys(rows, platform):
    return [v.get("haKey", v["key"]) if platform == "ha" else v["key"] for v in rows]


def validate(layout, profiles, hashes, sources):
    require(len(layout) == 12 and sum(map(len, layout.values())) == 48, "expected 12 services and 48 fields")
    require(set(layout) == set(profiles) == set(hashes), "service coverage")
    public = set()
    for service, rows in layout.items():
        require(re.fullmatch("[a-z0-9-]+", service), "invalid service id")
        matrix = profiles[service]
        require(set(matrix) == ({"podman"} if service == "woowtechbot" else {"ha", "podman"}), service)
        for platform, projected in matrix.items():
            if (service, platform) != ("omnigent", "podman"):
                public.add(f"{platform}/{service}")
            names = keys(rows, platform)
            require(len(set(names)) == len(rows) and set(names) == set(projected), f"{service}/{platform} keys")
            for row, name in zip(rows, names):
                field = projected[name]
                ident = f"{service}/{platform}/{name}"
                require(all(row[k].strip() for k in ("group", "label", "help")), ident)
                if ident == "tailscale/podman/hostname":
                    require(row["label"] == "節點名稱（選填）" and field["label"] == "節點名稱" and
                            field.get("required") and row.get("edit") == "preserve-blank", ident)
                else:
                    require(field["label"] == row["label"], ident + " label")
                require(field["type"] in {"boolean", "text", "password", "email", "number", "select"}, ident)
                require((field["type"] == "password") == (row.get("edit") == "secret"), ident + " secret")
                if field["type"] == "password":
                    require("default" not in field and "freshTarget" not in row, ident)
                if field["type"] == "select":
                    opts = field["options"]
                    require(opts and len(opts) == len(set(opts)), ident + " choices")
                    if "default" in field:
                        require(str(field["default"]) in opts, ident + " default")
                if service == "headscale" and name in {"ipv4_prefix", "ipv6_prefix"}:
                    require(row.get("edit") == "create" and
                            (platform != "podman" or field.get("when") == "first"), ident + " initial only")
        require(set(hashes[service]) == set(keys(rows, "podman")) and
                all(re.fullmatch("[a-f0-9]{64}", h) for h in hashes[service].values()), service + " platform coverage")
    require(public == set(sources) and len(public) == 22, "public source coverage")


def compare(expected, actual, where):
    diffs = []
    for key in sorted(expected.keys() | actual.keys()):
        if key not in actual or key not in expected:
            diffs.append(f"{where}/{key} key")
            continue
        a, b = expected[key], actual[key]
        for k in sorted(a.keys() | b.keys()):
            if k not in a or k not in b or fingerprint(a[k]) != fingerprint(b[k]):
                diffs.append(f"{where}/{key} {k}")
    return diffs


def check_local(layout, profiles, service, platform, root):
    rows = layout[service]
    names = keys(rows, platform)
    reader = defs.ha if platform == "ha" else defs.podman
    actual = reader(root, names)
    if platform == "ha" and service == "woowtechbot":
        # A restricted build can validate its labels and control types locally.
        reference = profiles[service]["podman"]
        failures = []
        for row in rows:
            name = row["key"]
            kind = "number" if name == "turns_max_running" else reference[name]["type"]
            if actual[name]["label"] != row["label"] or actual[name]["type"] != kind:
                failures.append(f"{platform}/{service}/{name} label or type")
        return failures
    failures = compare(profiles[service][platform], actual, f"{platform}/{service}")
    if service == "litellm" and platform == "podman":
        lines = (root / "config/litellm.env.example").read_text().splitlines()
        for row in rows:
            if "freshKey" in row:
                key, value = row["freshKey"], row["freshTarget"]
                matches = [line.split("=", 1)[1] for line in lines if line.startswith(key + "=")]
                if matches != [json.dumps(value) if isinstance(value, bool) else value]:
                    failures.append(f"podman/{service}/{row['key']} fresh")
    return failures

def check_paas(layout, hashes, xml, mapping):
    require(set(mapping) == set(layout), "platform map services")
    failures = []
    for service, rows in layout.items():
        table = mapping[service]
        require(set(table) == set(keys(rows, "podman")) and
                len(set(table.values())) == len(rows), service + " aliases")
        actual = defs.paas(xml, service, table.values())
        for row in rows:
            key = row["key"]
            item = actual.get(table[key])
            ident = f"paas/{service}/{key}"
            if item is None:
                failures.append(ident + " missing")
            elif item["label"] != row["label"]:
                failures.append(ident + " label")
            elif row.get("edit") == "create" and item.get("when") != "create":
                failures.append(ident + " editable")
            elif fingerprint(item) != hashes[service][key]:
                failures.append(ident + " definition")
    return failures


def check_omnigent(profiles):
    ui = (HERE.parents[1] / "apps-catalog/omnigent-settings.js").read_text()
    pairs = re.findall(r"\['features', '([^']+)', '([^']+)',", ui)
    data = profiles["omnigent"]["podman"]["features"]
    require(pairs == [(data["label"], data["type"])], "omnigent features")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for platform in ("ha", "podman"):
        parser.add_argument("--" + platform, metavar="SERVICE=DIR", action="append", default=[])
    parser.add_argument("--paas", type=Path, help="platform template XML")
    parser.add_argument("--mapping", type=Path, help="service to logical key to platform alias JSON")
    parser.add_argument("--public", action="store_true", help="read all 22 public inputs at reviewed commits")
    args = parser.parse_args()
    if bool(args.paas) != bool(args.mapping):
        parser.error("--paas and --mapping are required together")
    layout, profiles, hashes, sources = [load(HERE / name) for name in
        ("settings.json", "profiles.json", "paas-sha256.json", "sources.json")]
    validate(layout, profiles, hashes, sources)
    check_omnigent(profiles)
    failures = []
    print("Reviewed contract: 12 services, 48 fields. Local Omnigent UI checked.")
    if args.public:
        from public_sources import collect
        with collect(sources) as root:
            for source in sources:
                platform, service = source.split("/")
                failures.extend(check_local(layout, profiles, service, platform, root / source))
        print("Compared 22 pinned public package inputs.")
    for platform in ("ha", "podman"):
        for arg in getattr(args, platform):
            service, sep, directory = arg.partition("=")
            require(sep and directory and service in layout, "supply a known service and source directory")
            failures.extend(check_local(layout, profiles, service, platform, Path(directory)))
            print(f"Compared {platform}/{service}.")
    if args.paas:
        result = check_paas(layout, hashes, args.paas.read_bytes(), load(args.mapping))
        print(f"Platform keys present: {48 - sum(v.endswith(' missing') for v in result)}/48. "
              f"Matching profiles: {48 - len(result)}/48.")
        failures.extend(result)
    for name in failures:
        print(name, file=sys.stderr)
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
