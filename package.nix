{
  lib,
  stdenv,
  buildGo127Module,
  installShellFiles,
  asciidoctor,
  openssh,
  openssl,
}:

buildGo127Module (finalAttrs: {
  pname = "ssh-tpm-agent";
  version = "0.9.0-unstable-2026-12-06";

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./go.mod
      ./go.sum
      ./Makefile
      ./LICENSE
      ./.tarball-version-git
      ./agent
      ./askpass
      ./cmd
      ./contrib
      ./internal
      ./key
      ./man
      ./utils
    ];
  };

  proxyVendor = true;

  vendorHash = "sha256-N7JuMUy5Z+HVhxsqESlBkHcHVipRYM8ncx/wR77k1fw=";

  # Enable Go 1.27 runtime/secret.Do register, stack, and GC-heap erasure
  # around ML-DSA-87 seed unsealing and signing on supported Linux arches.
  env = lib.optionalAttrs (stdenv.hostPlatform.isLinux && (stdenv.hostPlatform.isx86_64 || stdenv.hostPlatform.isAarch64)) {
    GOEXPERIMENT = "runtimesecret";
  };

  ldflags = [
    "-s"
    "-w"
    "-X main.Version=${finalAttrs.version}"
  ];

  nativeBuildInputs = [
    installShellFiles
    asciidoctor
  ];

  buildInputs = [ openssl ];

  nativeCheckInputs = [ openssh ];

  # testscript invokes `go build`, which requires network/toolchain setup outside
  # the Go check sandbox. All unit, simulator, and agent tests still run.
  preCheck = ''
    rm cmd/scripts_test.go
  '';

  postInstall = ''
    make man TAG="v0.9.0" VERSION="${finalAttrs.version}"
    installManPage man/*.1
  '';

  meta = {
    description = "SSH agent for TPM 2.0 keys with hybrid ssh-mldsa87-p384 support";
    homepage = "https://github.com/Michael-C-Buckley/ssh-tpm-agent";
    license = lib.licenses.mit;
    platforms = lib.platforms.linux;
    mainProgram = "ssh-tpm-agent";
  };
})
