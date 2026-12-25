import 'dart:io';

import 'package:hooks/hooks.dart';
import 'package:native_toolchain_rust/native_toolchain_rust.dart';

import '../tool/prebuilt.dart';

export '../tool/prebuilt.dart'
    show reproducibleCargoEnvironment, resolveCargoHome;

const _prebuiltConfig = PrebuiltRustConfig(
  baseUrl: 'https://github.com/lollipopkit/rage/releases/download/prebuilt/',
  crateName: 'rage_ffi',
  assetName: 'src/ffi.dart',
);

/// Downloads a verified prebuilt `rage_ffi` library for the current target when
/// available, or builds `rust/` from source via Cargo as a fallback.
void main(List<String> args) async {
  await build(args, (input, output) async {
    if (await tryFetchPrebuiltRustAsset(
      input: input,
      output: output,
      config: _prebuiltConfig,
    )) {
      return;
    }

    await RustBuilder(
      assetName: 'src/ffi.dart',
      extraCargoEnvironmentVariables: {
        ...reproducibleCargoEnvironment(
          environment: Platform.environment,
          packageRoot: Directory.fromUri(input.packageRoot).path,
          isWindows: Platform.isWindows,
          input: input,
        ),
        ...debugBuildCargoEnvironment(
          linkingEnabled: input.config.linkingEnabled,
        ),
        ...deploymentTargetEnvironment(input),
      },
    ).run(input: input, output: output);
  });
}
