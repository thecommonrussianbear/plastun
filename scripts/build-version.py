"""Select one package version for all platforms before building any artifacts."""
import os
import re
import subprocess
import time

# Match the update clients' numeric limits and stable tag format.
PART = r"(0|[1-9][0-9]{0,8})"
VERSION = re.compile(r"\.".join([PART] * 3))


def package_version(requested, tags, code):
    """None means an unpublished build. An empty tag list means a new repository."""
    if requested and not VERSION.fullmatch(requested):
        raise ValueError("Укажите версию X.Y.Z без v или оставьте поле пустым")
    if tags is None:
        return requested or f"0.{code // 10**9}.{code % 10**9}"

    stable = (VERSION.fullmatch(tag[1:]) for tag in tags if tag.startswith("v"))
    last = max((tuple(map(int, m.groups())) for m in stable if m), default=None)
    if requested:
        if last and tuple(map(int, requested.split("."))) <= last:
            raise ValueError("Для публикации нужна версия выше " + ".".join(map(str, last)))
        return requested
    if last is None:
        return "0.1.0"
    major, minor, patch = last
    if patch == 999_999_999:
        raise ValueError("Укажите новую основную или дополнительную версию в поле release")
    return f"{major}.{minor}.{patch + 1}"


def main():
    # Keep the existing Android installation order across the two workflows.
    code = (int(time.time()) - 1735689600) * 2 + int(os.environ["FULL_BUILD"])
    if not 0 < code <= 2_100_000_000:
        raise ValueError("Недопустимый Android versionCode")

    tags = None
    if os.environ["PUBLISH"] == "true":
        repo = os.environ["GITHUB_REPOSITORY"]
        # Never interpret a failed or partially completed API request as no tags.
        tags = subprocess.check_output(
            ["gh", "api", "--paginate", f"repos/{repo}/tags?per_page=100", "--jq", ".[].name"],
            text=True,
        ).splitlines()
    version = package_version(os.environ.get("RELEASE_INPUT", ""), tags, code)
    subprocess.run(["dpkg", "--validate-version", version], check=True)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        print(f"apk={version}\ndeb={version}\ncode={code}", file=out)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        print(f"**Версия Plastun для всех платформ** — `{version}`", file=summary)
        if tags is not None:
            print(f"\nПосле успешной сборки и обязательных проверок запланирован релиз `v{version}`.", file=summary)


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        raise SystemExit(f"::error::{error}") from None
