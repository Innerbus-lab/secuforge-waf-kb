"""채널 목록(latest.json · latest.sig) 만들기 (KB 저장소 CI 에서 매일, 신선도 키로).

    python3 tools/kb/make_latest.py --package threat-kb-2027.01.zip \
        --url https://github.com/<조직>/secuforge-waf-kb/releases/download/2027.01/threat-kb-2027.01.zip \
        --key "$KB_TIMESTAMP_KEY_FILE" [--days 7] -o out/

- 패키지(이미 패키지 키로 서명된 것)의 manifest.json sha256 · version · seq 를 적고 기한(expires, 기본 7일)을 붙인다.
- 서버는 기한이 지난 목록을 실패로 본다: 매일 다시 만들어 올려야 한다(CI 가 멈추면 서버들이 알아챔).
- 신선도 키는 「어느 판이 최신인지」만 말한다. 이 키가 새도 패키지 내용은 바꿀 수 없다.
- 단독 실행: KB 저장소에는 이 파일과 wla/ed25519.py 를 tools/ 에 복사해 둔다(앱 저장소는 비공개라 CI 가 받을 수 없음).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    from wla import ed25519                                   # 앱 저장소 안
except ImportError:                                           # KB 저장소: 같은 폴더의 ed25519.py
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import ed25519  # type: ignore[no-redef]


def key_id(pub: bytes) -> str:
    """wla.kbpkg.key_id 와 같아야 한다(시험이 확인)."""
    return hashlib.sha256(pub).hexdigest()[:16]


def make_latest(package: Path, url: str, seed: bytes, days: int = 7, now: datetime | None = None) -> tuple[bytes, bytes]:
    with zipfile.ZipFile(package) as z:
        man_b = z.read("manifest.json")
        if "manifest.sig" not in z.namelist():
            raise SystemExit("패키지에 manifest.sig 가 없습니다: 먼저 tools/kb/sign.py 로 패키지 키 서명을 하세요")
    man = json.loads(man_b)
    exp = (now or datetime.now().astimezone()) + timedelta(days=days)
    body = json.dumps(dict(format=1, version=man["version"], seq=man["seq"], url=url,
                           manifest_sha256=hashlib.sha256(man_b).hexdigest(), expires=exp.isoformat(timespec="seconds")),
                      ensure_ascii=False, indent=1).encode("utf-8")
    sig = json.dumps(dict(key_id=key_id(ed25519.public_key(seed)), sig=base64.b64encode(ed25519.sign(seed, body)).decode())).encode()
    return body, sig


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--package", type=Path, required=True)
    ap.add_argument("--url", required=True, help="패키지를 받을 https 주소")
    ap.add_argument("--key", type=Path, required=True, help="신선도(timestamp) 비밀키 파일")
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("-o", "--out", type=Path, default=Path("."))
    a = ap.parse_args()
    if not a.url.startswith("https://") or not 1 <= a.days <= 30:
        raise SystemExit("--url 은 https, --days 는 1~30")
    body, sig = make_latest(a.package, a.url, bytes.fromhex(a.key.read_text().strip()), a.days)
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "latest.json").write_bytes(body)
    (a.out / "latest.sig").write_bytes(sig)
    print(f"{a.out}/latest.json · latest.sig ({json.loads(body)['version']}, 기한 {json.loads(body)['expires']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
