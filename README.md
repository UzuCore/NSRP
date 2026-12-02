# NSRP — Nintendo Switch 패키지 처리 도구

**NSRP**는 사용자가 제공한 Nintendo Switch 게임 패키지·컨테이너 파일을 검사하고 처리하는 **Windows GUI 프로그램**입니다. Rust 처리 엔진과 egui/eframe 기반의 화면을 사용하며, 자체 스트리밍 파서·생성기로 ROM을 처리합니다. 외부 ROM 처리 실행파일은 필요하지 않습니다.

> **주의:** 저장소와 배포 파일에는 게임 이미지, 콘솔 키(`prod.keys`, `title.keys`), 티켓, 사용자 데이터베이스가 포함되지 않습니다. 사용 권한이 있는 콘텐츠만 처리해야 합니다.

[최신 빌드 다운로드](https://github.com/UzuCore/NSRP/releases/latest) · [빌드 및 배포 안내](BUILD_RELEASE.md) · [모듈 구조](docs/architecture/NSRP_MODULES.md)

## 주요 기능

- **파일 분석:** NSP·NSZ·XCI·XCZ 등 지원 컨테이너의 구성과 메타데이터 확인
- **변환·압축·해제:** 지원하는 형식 간 변환과 압축·압축 해제
- **병합·분할:** 본편·업데이트·DLC를 CNMT 기반으로 판별해 병합하거나 구성별로 분할
- **타이틀 수정·패치:** 지원되는 NCA 구조에서 제목·아이콘 변경과 패치
- **한글패치 입력:** RomFS·ExeFS 폴더와 ZIP·7z 압축파일(암호화 7z 포함)을 파일 교체 패치로 적용합니다. xdelta·IPS는 지원하지 않습니다.
- **작업 안전성:** 취소 처리, 출력 검증, 원본 보호, 충돌 방지와 실패 시 복구
- **자동업데이트:** GitHub 공식 Release의 Git 커밋·매니페스트·SHA-256을 검증한 뒤 업데이트

파일 종류에 따라 지원 범위가 다를 수 있습니다. 알 수 없는 NCA/BKTR 구조는 기존 파일을 보호하기 위해 중단하며, 모든 게임이나 실기와의 호환성을 보장하지는 않습니다.

## 다운로드 및 실행

1. [GitHub Releases](https://github.com/UzuCore/NSRP/releases/latest)에서 `nsrp-win64.zip`을 다운로드한 뒤 원하는 폴더에 압축을 풉니다.
2. `nsrp.exe`를 실행합니다.
3. 처리할 파일을 추가하고 기능과 출력 형식을 선택하면 됩니다.

NSL과 동일하게 프로그램 제목 표시줄에는 **`NSRP  <커밋 앞 7자리>`**만 표시됩니다. 정보창과 업데이트 확인창에도 커밋을 사용하며, GitHub Release 제목 역시 **`NSRP <커밋 앞 7자리> (날짜 KST)`** 형식입니다. 전체 40자리 커밋은 정보창과 배포 매니페스트에 보존합니다. `Cargo.toml`의 숫자 버전은 Rust 내부 패키지·기존 자동업데이트 호환성용으로만 유지하며 사용자에게 버전으로 표시하지 않습니다.

업데이트는 **도움말 → 업데이트**에서 확인할 수 있습니다. 공식 GitHub 자산과 해시가 맞지 않으면 설치하지 않으며, 사용자의 설정·키·게임 파일은 업데이트 대상이 아닙니다.

## 소스 구성

```text
NSRP/
├── .github/workflows/windows-build.yml  # GitHub Actions 수동 Windows 빌드
├── src/                                # Rust GUI 및 처리 엔진
│   ├── formats/                        # PFS0, HFS0, NCA, NCZ, BKTR
│   ├── ops/                            # 변환, 병합, 패치, 복구
│   ├── updater.rs                       # GitHub 자산 및 SHA-256 검증
│   ├── update_ui.rs                      # 업데이트 UI
│   └── workspace.rs                      # 사용자별 작업 공간
├── bin/                                # 검증된 프리셋과 역사적 라이선스 고지
├── assets/                             # 프로그램 아이콘
├── licenses/                           # 외부 구성 요소 라이선스
├── scripts/                            # 빌드·패키징·검증·롤백 테스트
├── docs/architecture/                  # 구조 설명
├── Cargo.toml / Cargo.lock              # 내부 패키지 메타데이터·고정 의존성
├── rust-toolchain.toml                  # Rust 툴체인
├── build.bat                            # Windows Release 빌드
├── LICENSE / THIRD_PARTY_NOTICES.md     # 라이선스 고지
└── README.md
```

로컬 개발 환경에는 개인 키, 테스트 게임, 출력물, QA 로그가 별도로 존재할 수 있지만 **공개 Git 저장소에는 등록하지 않습니다**. 공개 소스만으로 빌드할 수 있으며 상위 폴더의 `bin` 또는 `assets`를 요구하지 않습니다.

CNMT 검사·편집, Control 추출, 일반 NCA 분해, Program 추출·재패키징 및 XCI 생성은 모든 빌드에서 네이티브 엔진을 사용합니다. hactool, hactoolnet 및 hacbuild는 현재 소스의 빌드 입력, 내장 리소스 및 실행 경로에서 모두 제거했습니다. 기존 Cargo 호환 기능 이름은 더 이상 외부 도구를 활성화하지 않습니다. XCI의 명시적 역사적 INI 호환 옵션은 Windows 프로필 API로 처리합니다. 본편 없이도 모든 재배치가 업데이트 자체에 포함된 인증된 BKTR은 독립적으로 분해합니다. 검증되지 않은 구조, 필요한 키나 본편이 없는 입력은 무결성 검사를 우회하지 않으며 원래 출력과 추출된 원시 NCA를 보존합니다. [외부 라이선스 고지](THIRD_PARTY_NOTICES.md)를 참고하세요.

구형 NCA0의 일반 키 영역 및 본문 XTS, 평문 NCA0/NCA2/NCA3의 인증된 PartitionFS·RomFS와 압축 저장소는 읽기 전용으로 처리합니다. 원래 헤더의 암호화 표시를 유지하는 평문 아카이브도 복호화를 중복 수행하지 않습니다. NCA0 본편과 최신 업데이트 결합, 입력 자체의 고정 키 영역 검출, Windows 기본 암호화 API의 RSA-OAEP SHA-256 복호화를 지원합니다. 베타 RSA 키 영역은 사용자가 승인된 키 파일에 제공한 `beta_nca0_rsa_modulus`, `beta_nca0_rsa_prime1`, `beta_nca0_rsa_prime2`, 선택적 `beta_nca0_rsa_public_exponent`(기본 65537)를 요구합니다. RSA 동작은 합성 참조로 검증했으며 실제 베타 NCA 및 고정 키 아카이브의 실물 호환성은 아직 확인하지 않았습니다. 키 데이터는 내장하지 않습니다.

NSZ 및 XCZ의 복원은 NCZ 메타데이터에서 전체 출력 길이를 계산하여 디스크 공간을 사전 검사하고, 실제로 기록된 멤버 길이를 확인합니다. 대용량 NSP/XCI 입력은 읽기 전용 안정 핸들과 원본 동일성 검사로 보호합니다. 압축 출력에 사용되지 않는 평문 SHA-256 계산만 생략하며, 복원 시 독립 CNMT SHA-256 및 역사적 헤더 검증은 유지합니다. 반복 블록의 압축 입력 버퍼는 최대 사용 길이까지 재사용하되 현재 블록의 유효 범위만 읽습니다. Release에서는 SHA-256 연산도 속도 최적화하여 전체 CNMT/IVFC 검증을 가속하며, 역사적 헤더 후보들은 같은 본문을 한 번에 읽어 비교합니다. 사용 가능한 title key가 없는 헤더 복원은 실행하지 않고, 대용량 후보 해시 계산 도중 작업 취소를 확인합니다. 스트림 압축은 zstd의 대형 자동 작업 버퍼를 제한하고 고압축·장거리 모드의 내부 동시 작업자 수를 제한합니다. 압축 레벨·윈도우·형식은 보존하며 메모리 사용량은 zstd 컨텍스트와 입력에 따라 달라집니다. NCZ 블록 복원은 총 데이터 버퍼 예산 128MiB 안에서만 두 버퍼를 교대 사용해 읽기·복호화·기록을 겹칩니다. 가용 물리 메모리, 압축 레벨, 입력 크기에 따라 내부 압축 작업자 수와 중복 컨텍스트를 조정하며, 작은 스트림에는 실제 입력 길이를 전달합니다. 메모리형 NCZ API도 동일한 섹션·블록 길이 검사를 수행합니다. 압축 레벨과 형식은 유지하고 내부 스케줄링만 조정하므로 압축 파일의 바이트는 달라질 수 있으나 복원 데이터는 검증합니다.

XCZ ??? ?? ???? ???? ??? ?? ? ??? ?? HFS0 ??? NCZ? ???? ?????? ?????. ?? ??? ?? HFS0 ?????????? ?? ????, ???? ?? ?? ???? ???? ??? ??? ?????. ??? CNMT ??? ?? ?? ?? ?? ???? ????, ?? ????? ????? ??? ????? ????? ??? ?? ?? ?? ?? ?????. ?? ?? ???? ??? ?? NCZ?? ?? ?? ???? ??? ?????. ?? ?? ???? ??? ?? ??? ???? ?? ????.

고정 크기 Control 편집은 내부 섹션 복사 대신 제자리 복호화와 64KiB 단위 교체를 사용합니다. IVFC는 완전한 블록을 직접 해시하고 마지막 짧은 블록만 규격대로 0으로 패딩합니다.

인증된 BKTR 결합에서는 평문 NCA2/NCA3의 CTR-EX 업데이트 및 평문 CTR/XTS 본편을 네이티브로 읽습니다. 압축 RomFS와 독립적인 ExeFS 선택 분해도 지원합니다. 대응하는 본편 섹션이 없더라도 모든 재배치가 업데이트 자체를 참조하는 경우에는 처리하며, 실제 본편 데이터가 필요한 매핑은 출력 생성 전에 거부합니다.

## 소스에서 빌드

**Windows** 환경에서 Rust/Cargo와 PowerShell이 필요합니다. 소스 루트에서 실행하면 됩니다.

```cmd
build.bat
```

스크립트는 체크섬 목록의 입력 4개의 SHA-256을 검증하고, 고정된 의존성으로 Release를 빌드한 뒤 허용된 파일만 `dist/nsrp-win64.zip`으로 패키징합니다.

개별 검수 명령:

```cmd
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --lib
cargo test --locked --bin nsrp -- --test-threads=1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\test-auto-update.ps1 -RunDelayedFailure
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\check-third-party-attribution.ps1
```

GUI와 Windows OLE 통합 테스트는 동일 프로세스의 전역 GUI 상태를 보호하도록 직렬 실행합니다.

## 커밋 버전, GitHub Actions 및 업데이트

- 표시용 버전은 **Git 커밋 앞 7자리**입니다. 실행파일에는 전체 40자리 소스 커밋이 포함됩니다.
- GitHub Actions는 `workflow_dispatch`로 **수동 실행**합니다. `git push`만으로 Release가 게시되지는 않습니다.
- Windows CI는 코드 포맷·테스트·정적 검사, 실행파일 빌드, ZIP 무결성 확인, 격리된 자동업데이트·롤백 시험을 수행합니다.
- 공개 Release는 외부 라이선스를 검토한 뒤 `publish_release`를 명시적으로 선택해야 생성됩니다.
- GitHub Release **제목과 본문은 커밋 기준**이며 숫자 버전을 표시하지 않습니다. NSL과 동일하게 고유 다운로드 식별자로 `build-YYYYMMDD-HHMMSS-KST-rN` 태그를 유지합니다. ZIP에는 `nsrp.exe`, 내부 호환성 메타데이터·전체 커밋·SHA-256을 기록한 `nsrp-manifest.json`, 필수 라이선스 고지가 들어 있습니다.

업데이트는 공식 UzuCore/NSRP Release의 커밋을 비교해 다운그레이드를 방지하고, ZIP 안의 허용된 파일과 SHA-256을 검증합니다. NSRP 프로세스가 종료되면 **해당 실행파일 폴더의 `nsrp.exe`와 `nsrp-manifest.json`만** 교체하고, 실패하면 이전 파일을 복원합니다. 사용자 키·설정·게임·샘플 및 알 수 없는 파일은 변경하지 않습니다. ZIP 안의 임의 실행파일이나 설치 스크립트를 실행하지도 않습니다.

## 지원 범위와 안전성

기본 XCI 프리셋은 실제 마지막 섹터 기반 카드 용량 판정으로 32GiB+512바이트까지 네이티브 생성합니다. 특수 프리셋·미검증 레이아웃이 필요한 경우 `cargo build --release --locked --all-features`로 명시적 호환 빌드를 사용할 수 있습니다.

`cargo test --locked --no-default-features --lib`는 외부 실행 파일을 전혀 포함하지 않는 검증 프로필입니다. 기본 빌드에도 외부 실행 파일을 포함하지 않습니다. 모든 특수 NCA 구조가 검증되었다는 의미는 아니므로, 필요한 경우 별도의 명시적 호환 빌드를 사용할 수 있습니다.

표준 SHA-256 PartitionFS 메타데이터의 동일 길이 수정은 원본 계층 해시 및 CNMT 일치를 검증한 뒤 Rust로 처리합니다. 평문·CTR·XTS 및 검증된 권리 관리 CTR을 지원하며, 미검증 구조는 호환 경로를 유지합니다. 수정 데이터의 내부 해시가 일치해도 Nintendo의 원래 서명 유효성을 보장하지 않습니다.

Program NCA 패치와 Control NCA의 제목·아이콘 변경은 지원하는 IVFC/PFS0 구조를 네이티브 코드로 재생성합니다. 크기 변경과 검증된 BKTR 평탄화도 처리하지만, 알 수 없는 희소·압축·특수 저장 구조는 **안전하게 실패**하도록 설계했습니다. 모든 NCA 구조를 지원한다는 뜻은 아닙니다.

본 도구는 **사용 권한을 가진 콘텐츠**를 처리하기 위한 소프트웨어입니다. 실제 `prod.keys`, `title.keys`, 개인 티켓이나 ROM 샘플을 저장소·이슈에 게시하지 마세요. 실기 설치를 위한 서명·권한 검사를 우회하지 않으며, 합성 파일·에뮬레이터 GUI 테스트가 실기 호환성을 입증하지는 않습니다.

### egui GUI

The default GUI is egui/eframe 0.37 with the helper-free native Rust profile. The historical backend is opt-in only. Equivalent explicit native build:

```powershell
cargo build --release --locked --no-default-features --features egui-ui
cargo test --release --locked --no-default-features --features egui-ui --bin nsrp -- --test-threads=1
```

All Cargo feature profiles are native-only. The legacy-nca-tools and legacy-hactoolnet feature names are inert compatibility aliases for existing build commands. For historical Windows INI syntax compatibility, add legacy-xci-builder; this uses the native XCI writer and does not embed or execute hacbuild. The earlier GUI is preserved in Git history. Rust 1.95 or newer is required. Use the pinned toolchain. The migration branch must pass release gates before publication.


## 라이선스

NSRP 자체 소스는 [MIT 라이선스](LICENSE)를 사용하고, 외부 도구와 UI 구성 요소에는 각각 별도의 라이선스가 적용됩니다.

- **egui/eframe 0.37.0:** MIT 또는 Apache-2.0. 관련 고지는 THIRD_PARTY_NOTICES.md에 포함합니다.
- **hactool / hacbuild / LibHac:** [외부 라이선스 고지](THIRD_PARTY_NOTICES.md)에서 출처와 적용 라이선스를 확인할 수 있습니다.
- **Mbed TLS:** hactool의 암호화 구성 요소에 필요한 [Apache-2.0 고지 원문](licenses/mbedtls-Apache-2.0.txt)을 변경 없이 보관합니다.
- **sevenz-rust2 0.25.0:** 외부 7z 실행파일 없이 7z를 처리하는 Apache-2.0 라이브러리입니다. [라이선스 원문](licenses/sevenz-rust2-Apache-2.0.txt)을 배포에 포함합니다.

더 자세한 내용은 [빌드·배포 문서](BUILD_RELEASE.md)와 [NSRP 모듈 구성](docs/architecture/NSRP_MODULES.md)을 참고하세요.
