// PS4 Firmware 14.05 WebKit gadget parity gate
// Reference: 14.04 differential analysis in docs/PS4_1404_DIFFERENTIAL_ANALYSIS.md
// IMPORTANT: 14.05 is NOT assumed compatible. Gadgets are exposed only if the
// supplied decrypted libSceNKWebKit.sprx has the exact 14.04 SHA-256 below.
// This verifies binary identity; it does not establish that a WebKit exploit works.

'use strict';

const fs = require('node:fs');
const crypto = require('node:crypto');

const REFERENCE = Object.freeze({
  firmware: '14.04',
  module: 'libSceNKWebKit.sprx',
  size: 70255992,
  sha256: '48fa2ace61dfb4598f171fe9420a0b0f5ad965e124921819929838fc84ea16bb'
});

const GADGETS = Object.freeze({
  // Control flow / stack pivot
  wk_RET: 0x00004032,
  wk_LEAVE_RET: 0x0001C2F7,
  wk_XCHG_RAX_RSP_RET: 0x03F755A8,

  // Register pops
  wk_POP_RAX_RET: 0x00014504,
  wk_POP_RBX_RET: 0x0000B9E8,
  wk_POP_RCX_RET: 0x0001FADE,
  wk_POP_RDX_RET: 0x001305BA,
  wk_POP_RSI_RET: 0x0007245E,
  wk_POP_RDI_RET: 0x00060480,
  wk_POP_RBP_RET: 0x000040B6,
  wk_POP_RSP_RET: 0x00073017,
  wk_POP_R8_RET: 0x0230CBE1,
  wk_POP_R12_RET: 0x0242AB15,
  wk_POP_R14_RET: 0x000A9E91,
  wk_POP_R15_RET: 0x0006047F,

  // Register transfer / memory primitives
  wk_MOV_RAX_RDI_RET: 0x00023320,
  wk_MOV_RDX_RAX_RET: 0x001CEBA9,
  wk_MOV_QWORD_RDI_RAX_RET: 0x0000948B,
  wk_MOV_RAX_QWORD_RAX_RET: 0x00014021,
  wk_MOV_RAX_QWORD_RDI_RET: 0x000E2EA0,

  // Arithmetic
  wk_ADD_RAX_RCX_RET: 0x00084F67,
  wk_SUB_RAX_RCX_RET: 0x0098736C,
  wk_XOR_RAX_RAX_RET: 0x023D14F6,
  wk_INC_RAX_RET: 0x00C5E51C,

  // Flow redirection
  wk_JMP_RAX: 0x00004082,
  wk_CALL_RAX: 0x00004041,
  wk_JMP_RCX: 0x00012A2A,

  // Multi-register sequences
  wk_POP_R13_POP_R14_POP_R15_RET: 0x0006047B,
  wk_POP_RBX_POP_RBP_RET: 0x0000AD0F
});

function sha256File(filePath) {
  const bytes = fs.readFileSync(filePath);
  return {
    size: bytes.length,
    sha256: crypto.createHash('sha256').update(bytes).digest('hex')
  };
}

function verify14_05Module(filePath) {
  const measured = sha256File(filePath);
  const sameSize = measured.size === REFERENCE.size;
  const sameHash = measured.sha256 === REFERENCE.sha256;

  if (!sameSize || !sameHash) {
    return Object.freeze({
      verified: false,
      targetFirmware: '14.05',
      referenceFirmware: REFERENCE.firmware,
      measured,
      expected: { size: REFERENCE.size, sha256: REFERENCE.sha256 },
      gadgets: null,
      reason: 'The 14.05 module is not byte-identical to the verified 14.04 reference. Do not reuse these offsets.'
    });
  }

  return Object.freeze({
    verified: true,
    targetFirmware: '14.05',
    referenceFirmware: REFERENCE.firmware,
    measured,
    gadgets: GADGETS,
    note: 'Module identity verified against the repository 14.04 reference. This does not verify exploitability or other firmware components.'
  });
}

if (require.main === module) {
  const filePath = process.argv[2];
  if (!filePath) {
    console.error('Usage: node 1405.js <decrypted-libSceNKWebKit.sprx>');
    process.exitCode = 2;
  } else {
    const result = verify14_05Module(filePath);
    console.log(JSON.stringify(result, null, 2));
    if (!result.verified) process.exitCode = 1;
  }
}

module.exports = { REFERENCE, GADGETS, sha256File, verify14_05Module };
