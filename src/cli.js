#!/usr/bin/env node
import { createAttestation, verifyAttestation } from './core.js';
const [command,...args]=process.argv.slice(2), directory=args[0]??'.';
try {
 if(command==='attest'){const {attestation,destination}=await createAttestation(directory);console.log(`Attestation created: ${destination}\nFiles: ${attestation.fileCount}\nSHA-256 root: ${attestation.rootDigest}`);}
 else if(command==='verify'){const r=await verifyAttestation(directory);console.log(r.valid?'VERIFICATION PASSED':'VERIFICATION FAILED');console.log(`Expected: ${r.expectedRootDigest}\nActual:   ${r.actualRootDigest}`);for(const [n,v] of [['Changed',r.changed],['Missing',r.missing],['Added',r.added]])if(v.length)console.log(`${n}:\n${v.map(x=>`  - ${x}`).join('\n')}`);if(!r.valid)process.exitCode=1;}
 else {console.log('VSA Engine 0.1.0\nUsage: node src/cli.js attest [directory]\n       node src/cli.js verify [directory]');if(command)process.exitCode=2;}
} catch(e){console.error(`VSA error: ${e.message}`);process.exitCode=1;}
