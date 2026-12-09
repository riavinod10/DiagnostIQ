import sys

from app.config import load_config_file
from app.fetch import fetch_json
from app.render import render_summary
from app.sqlfmt import tidy_sql


def run(config_path):
    cfg = load_config_file(config_path)
    records = fetch_json(cfg["url"])
    return render_summary(cfg["title"], records, tidy_sql(cfg.get("query", "")))


if __name__ == "__main__":
    print(run(sys.argv[1]))
