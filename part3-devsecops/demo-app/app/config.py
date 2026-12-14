import yaml


def load_config(text):
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ValueError("config must be a mapping")
    data.setdefault("title", "Report")
    return data


def load_config_file(path):
    with open(path, encoding="utf-8") as f:
        return load_config(f.read())
