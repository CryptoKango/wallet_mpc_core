import 'dart:ffi';
import 'package:cndt_mpc_bindings/cndt_mpc_bindings.dart';

/// 加载指定动态库，核对 Dart 绑定的 ABI 版本、能力查询与诊断参数校验。
///
/// [args] 仅含一个元素，即待加载的主机动态库路径。
/// 返回值为 void；ABI 版本、能力声明或诊断调用不符合预期时抛出 StateError。
void main(List<String> args) {
  final sdk = CndtMpcBindings(DynamicLibrary.open(args.single));
  if (sdk.cndt_mpc_abi_version() != 1) {
    throw StateError('Unexpected SDK ABI revision');
  }
  if (sdk.cndt_mpc_log_set_level(2) != 0 ||
      sdk.cndt_mpc_log_read(nullptr, 0, nullptr) != 1) {
    throw StateError('Unexpected diagnostic ABI result');
  }
  for (final id in [
    CNDT_MPC_SUITE_DKLS23_SECP256K1,
    CNDT_MPC_SUITE_FROST_ED25519,
    CNDT_MPC_SUITE_FROST_TAPROOT,
    0xffffffff,
  ]) {
    if (sdk.cndt_mpc_supports_dkg(id) != 0) {
      throw StateError('Unexpected DKG support for suite $id');
    }
  }
  if (sdk.cndt_mpc_log_set_level(0) != 0) {
    throw StateError('Could not clear discovery diagnostics');
  }
}
