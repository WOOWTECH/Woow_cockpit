"""Read only public configuration definitions. Never load an installed env file."""
import hashlib
import re
import json
import xml.etree.ElementTree as ET
import yaml


def digest(obj):
    wire = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(wire.encode()).hexdigest()


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate JSON property")
    return dict(pairs)


def index(items, key):
    out = {}
    for item in items:
        name = item[key]
        if name in out:
            raise ValueError(f"repeated {key}: {name}")
        out[name] = item
    return out


def shape(field, label, kind, choices=(), *, when=None, minimum=None):
    if kind == "password" and field.get("default") not in (None, ""):
        raise ValueError("unexpected secret default")
    result = {"label": label, "type": kind}
    if "default" in field and kind != "password":
        result["default"] = field["default"]
    if choices:
        result["options"] = [x["value"] if isinstance(x, dict) else x for x in choices]
    if when:
        result["when"] = when
    if minimum:
        result["since"] = minimum
    return result


def ha(root, keys):
    cfg = yaml.safe_load((root / "config.yaml").read_bytes())
    labels = yaml.safe_load((root / "translations/zh-Hant.yaml").read_bytes())["configuration"]
    out = {}
    for k in keys:
        t = cfg["schema"][k].rstrip("?")
        base = t.split("(")[0]
        kind = {"bool": "boolean", "int": "number", "list": "select", "password": "password"}.get(base, "text")
        opts = t[5:-1].split("|") if base == "list" else ()
        raw = {"default": cfg["options"][k]} if k in cfg.get("options", {}) else {}
        out[k] = shape(raw, labels[k]["name"], kind, opts)
        out[k]["policy"] = digest([cfg["schema"][k], labels[k]])
    return out


def podman(root, keys):
    cfg = json.loads((root / "config/settings.json").read_bytes(), object_pairs_hook=unique)
    by_key = index(cfg["fields"], "key")
    out = {}
    for k in keys:
        f = by_key[k]
        profile = shape(f, f["label"], f["type"], f.get("options"), when=f["apply"])
        if f.get("required"):
            profile["required"] = True
        profile["policy"] = digest(f)
        out[k] = profile
    return out


def paas(xml, service, keys, *, full=False):
    record = "cloud_app_" + service.replace("-", "_")
    entries = ET.fromstring(xml).findall(f".//record[@id='{record}']")
    if len(entries) != 1:
        raise ValueError(f"expected one {record}")
    specs = entries[0].findall("field[@name='helm_value_specs']")
    if len(specs) != 1:
        raise ValueError(f"expected one field list for {record}")
    data = json.loads(specs[0].text, object_pairs_hook=unique)
    required = {item["key"] for item in data.get("required", [])}
    fields = index(data.get("required", []) + data.get("optional", []), "key")
    out = {}
    for k in keys:
        if k not in fields:
            continue
        f = fields[k]
        out[k] = shape(f, f["label"], f["type"], f.get("options"),
                       when="create" if f.get("create_only") is True else None, minimum=f.get("min_chart"))
        if full:
            # Pin constraints, confirmation, secret bindings, order and help without exporting them.
            out[k]["policy"] = digest([k in required, list(fields).index(k), f])
    return out
