"""CHROMA v0.3 — Bi-OS Color-Tagged Nomadic Epistemic Programming Language."""

from __future__ import annotations

__version__ = "0.3.8"

from .compiler import ChromaCompileError, compile_source
from .isa import (
    CHRM_MAGIC,
    CHRM_VERSION,
    VALID_DATA_PROVENANCES,
    ChromaModule,
    ChromaValue,
    Color,
    Opcode,
    Truth3,
    analyze_code_boundaries,
    decode_module,
    disassemble_module,
    encode_module,
    verify_module_static,
)
from .owner import (
    OWNER_APPROVAL_SCHEMA,
    NodeIdentity,
    OwnerAuthority,
    ed25519_rfc8032_selftest,
    verify_owner_approval,
)
from .policy import (
    NODE_POLICY_SCHEMA,
    CommandPolicy,
    NodePolicy,
    PolicyError,
    is_launcher_command,
    validate_typed_arg,
)
from .ppmc_oracle import PPMCModel, ppmc_windowed_endorse_evaluator
from .replay_store import (
    REPLAY_STORE_SCHEMA,
    ReplayStore,
    ReplayStoreError,
    default_replay_store_path,
)
from .vm import (
    ChromaFreezeFrame,
    ChromaKeyring,
    ChromaRuntimeError,
    ChromaVM,
    VMResult,
    VMStatus,
    build_hmac_keyring,
    build_node_identities,
)

__all__ = [
    "__version__",
    "CHRM_MAGIC",
    "CHRM_VERSION",
    "VALID_DATA_PROVENANCES",
    "Color",
    "Truth3",
    "Opcode",
    "ChromaValue",
    "ChromaModule",
    "encode_module",
    "decode_module",
    "disassemble_module",
    "analyze_code_boundaries",
    "verify_module_static",
    "compile_source",
    "ChromaCompileError",
    "PPMCModel",
    "ppmc_windowed_endorse_evaluator",
    "OWNER_APPROVAL_SCHEMA",
    "NodeIdentity",
    "OwnerAuthority",
    "ed25519_rfc8032_selftest",
    "verify_owner_approval",
    "NODE_POLICY_SCHEMA",
    "CommandPolicy",
    "NodePolicy",
    "PolicyError",
    "is_launcher_command",
    "validate_typed_arg",
    "REPLAY_STORE_SCHEMA",
    "ReplayStore",
    "ReplayStoreError",
    "default_replay_store_path",
    "ChromaKeyring",
    "ChromaVM",
    "ChromaFreezeFrame",
    "ChromaRuntimeError",
    "VMResult",
    "VMStatus",
    "build_hmac_keyring",
    "build_node_identities",
]
