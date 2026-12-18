import os

def apply_env_overrides(namespace, types):
    for key, kind in types.items():
        value = os.environ.get(key)
        if value is None:
            continue
        if kind == "bool": value = value.strip().lower() in {"1", "true", "yes", "on"}
        elif kind == "int": value = int(value)
        elif kind == "float": value = float(value)
        elif kind == "list_str_multiline": value = [line.strip() for line in value.splitlines() if line.strip()]
        namespace[key] = value
