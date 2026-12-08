# SecuForge WAF 위협 KB 채널

SecuForge WAF 분석 서버(오픈망 설정)가 위협 KB 새 판을 받아 가는 배포 채널입니다. 이 저장소에는 **서명된 KB 패키지와 서명 도구만** 있고 비밀은 없습니다.

## 서버가 받는 것

`https://github.com/Innerbus-lab/secuforge-waf-kb/releases/latest/download/`

| 파일 | 내용 | 서명 |
|---|---|---|
| `threat-kb-<판>.zip` | 위협 KB 패키지(시그니처 · 표본 · 매니페스트) | **패키지 키**(오프라인 PC 에서만) |
| `latest.json` · `latest.sig` | 지금 최신 판 · 패키지 해시 · 기한(7일) | **신선도 키**(이 저장소 CI 비밀값 `KB_TIMESTAMP_KEY`) |

서버는 두 서명과 기한 · 판 순서(seq)를 모두 확인한 뒤에만 받습니다. 신선도 키만으로는 판 내용을 바꿀 수 없습니다.

## 판 올리기

1. 오프라인 PC: 앱 저장소에서 `tools/kb/make_package.py` 로 만들고 `tools/kb/sign.py` 로 서명
2. `gh release create <판> threat-kb-<판>.zip --title "위협 KB <판>" --notes "변경 요약"` (태그 = 판, zip 하나, 초안 · 사전 배포 아님)
3. 워크플로 `latest` 가 같은 릴리스에 `latest.json` · `latest.sig` 를 올림(릴리스 때 + 매일 KST 06:17 다시 서명)

자세한 절차 · 문제 해결: 앱 저장소 `docs/open-network-kb-setup.md`

## 주의

- **패키지 키는 이 저장소 · CI 어디에도 두지 않습니다.**
- 예약 워크플로는 저장소에 60일 동안 활동이 없으면 GitHub 가 끕니다. 알림 메일을 받으면 Actions 탭에서 다시 켜세요. 7일 넘게 멈추면 모든 서버가 「채널 목록의 기한이 지났습니다」를 띄웁니다.
- `tools/` 의 두 파일은 앱 저장소(비공개)의 `tools/kb/make_latest.py` · `wla/ed25519.py` 사본입니다. 바꿀 때는 앱 저장소에서 고친 뒤 복사합니다.
