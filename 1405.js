// Firmware module parity checker (non-operational integrity tooling).
// Compares two user-supplied decrypted module files; it does not extract,
// enumerate, or execute gadgets and does not infer firmware compatibility.

'use strict';

const fs = require('node:fs');
const crypto = require('node:crypto');

function describe(filePath) {
  const bytes = fs.readFileSync(filePath);
  return Object.freeze({
    path: filePath,
    size: bytes.length,
    sha256: crypto.createHash('sha256').update(bytes).digest('hex')
  });
}

function compareModules(referencePath, candidatePath) {
  const reference = fs.readFileSync(referencePath);
  const candidate = fs.readFileSync(candidatePath);
  const referenceInfo = describe(referencePath);
  const candidateInfo = describe(candidatePath);
  const sameSize = reference.length === candidate.length;
  const sameBytes = sameSize && reference.equals(candidate);

  let differingBytes = null;
  if (sameSize) {
    differingBytes = 0;
    for (let i = 0; i < reference.length; i += 1) {
      if (reference[i] !== candidate[i]) differingBytes += 1;
    }
  }

  return Object.freeze({
    identical: sameBytes,
    sameSize,
    differingBytes,
    reference: referenceInfo,
    candidate: candidateInfo,
    conclusion: sameBytes
      ? 'The supplied files are byte-identical. This establishes module identity only.'
      : 'The supplied files differ. No offsets or compatibility assumptions should be carried across.'
  });
}

if (require.main === module) {
  const [referencePath, candidatePath] = process.argv.slice(2);
  if (!referencePath || !candidatePath) {
    console.error('Usage: node 1405.js <14.04-module> <14.05-module>');
    process.exitCode = 2;
  } else {
    try {
      const result = compareModules(referencePath, candidatePath);
      console.log(JSON.stringify(result, null, 2));
      if (!result.identical) process.exitCode = 1;
    } catch (error) {
      console.error(`Unable to compare modules: ${error.message}`);
      process.exitCode = 2;
    }
  }
}

module.exports = { describe, compareModules };
