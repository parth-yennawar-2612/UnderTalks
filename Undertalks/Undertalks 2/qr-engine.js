/* -----------------------------------------------------------
 * Undertalks ISO-18004 QR Code Encoder & Decoder (Zero Dependencies)
 * Supports Byte-mode Versions 1–10 (ECC Level M) for Room Invites
 * ----------------------------------------------------------- */
(function (rootScope) {
  "use strict";

  // GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
  var EXP = new Uint8Array(512);
  var LOG = new Uint8Array(256);
  (function initGF() {
    var x = 1;
    for (var i = 0; i < 255; i++) {
      EXP[i] = x;
      LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (var j = 255; j < 512; j++) {
      EXP[j] = EXP[j - 255];
    }
  })();

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return EXP[LOG[a] + LOG[b]];
  }

  function gfDiv(a, b) {
    if (a === 0) return 0;
    if (b === 0) throw new Error("Division by zero in GF(256)");
    return EXP[(LOG[a] + 255 - LOG[b]) % 255];
  }

  function polyMul(p, q) {
    var r = new Uint8Array(p.length + q.length - 1);
    for (var i = 0; i < p.length; i++) {
      for (var j = 0; j < q.length; j++) {
        r[i + j] ^= gfMul(p[i], q[j]);
      }
    }
    return r;
  }

  function rsGeneratorPoly(ecLen) {
    var poly = new Uint8Array([1]);
    for (var i = 0; i < ecLen; i++) {
      poly = polyMul(poly, new Uint8Array([1, EXP[i]]));
    }
    return poly;
  }

  function rsComputeRemainder(dataBytes, ecLen) {
    var gen = rsGeneratorPoly(ecLen);
    var res = new Uint8Array(ecLen);
    for (var i = 0; i < dataBytes.length; i++) {
      var factor = dataBytes[i] ^ res[0];
      for (var j = 0; j < ecLen - 1; j++) res[j] = res[j + 1];
      res[ecLen - 1] = 0;
      if (factor !== 0) {
        for (var k = 0; k < ecLen; k++) {
          res[k] ^= gfMul(gen[k + 1], factor);
        }
      }
    }
    return res;
  }

  function rsDecodeBlock(received, ecLen) {
    var n = received.length;
    var msg = new Uint8Array(received);
    var syndromes = new Uint8Array(ecLen);
    var hasError = false;
    for (var i = 0; i < ecLen; i++) {
      var s = 0;
      var root = EXP[i];
      for (var j = 0; j < n; j++) {
        s = gfMul(s, root) ^ msg[j];
      }
      syndromes[i] = s;
      if (s !== 0) hasError = true;
    }
    if (!hasError) return msg;

    // Berlekamp-Massey for error locator polynomial
    var C = [1];
    var B = [1];
    var L = 0;
    var m = 1;
    var b = 1;
    for (var k = 0; k < ecLen; k++) {
      var d = syndromes[k];
      for (var idx = 1; idx <= L; idx++) {
        d ^= gfMul(C[idx] || 0, syndromes[k - idx]);
      }
      if (d === 0) {
        m += 1;
      } else if (2 * L <= k) {
        var T = C.slice();
        var scale = gfDiv(d, b);
        while (C.length < B.length + m) C.push(0);
        for (var p = 0; p < B.length; p++) {
          C[p + m] ^= gfMul(scale, B[p]);
        }
        L = k + 1 - L;
        B = T;
        b = d;
        m = 1;
      } else {
        var scale2 = gfDiv(d, b);
        while (C.length < B.length + m) C.push(0);
        for (var q = 0; q < B.length; q++) {
          C[q + m] ^= gfMul(scale2, B[q]);
        }
        m += 1;
      }
    }

    var numErr = C.length - 1;
    if (numErr * 2 > ecLen) return null;

    // Chien search for error positions
    var errPos = [];
    for (var pos = 0; pos < n; pos++) {
      var xInv = EXP[(255 - pos) % 255];
      var val = 0;
      for (var r = C.length - 1; r >= 0; r--) {
        val = gfMul(val, xInv) ^ C[r];
      }
      if (val === 0) {
        errPos.push(pos);
      }
    }
    if (errPos.length !== numErr) return null;

    // Error evaluator Omega(x) = (S(x) * C(x)) mod x^ecLen
    var omega = new Uint8Array(ecLen);
    for (var si = 0; si < ecLen; si++) {
      for (var ci = 0; ci < C.length; ci++) {
        if (si + ci < ecLen) {
          omega[si + ci] ^= gfMul(syndromes[si], C[ci]);
        }
      }
    }

    // Derivative C'(x) in GF(2^8): odd terms drop to 0, even indices shift
    for (var ei = 0; ei < errPos.length; ei++) {
      var pIdx = errPos[ei];
      var Xinv = EXP[(255 - pIdx) % 255];
      var omegaVal = 0;
      for (var oi = ecLen - 1; oi >= 0; oi--) {
        omegaVal = gfMul(omegaVal, Xinv) ^ omega[oi];
      }
      var deriv = 0;
      for (var di = 1; di < C.length; di += 2) {
        var pow = (di - 1);
        var xPow = pow === 0 ? 1 : EXP[(LOG[Xinv] * pow) % 255];
        deriv ^= gfMul(C[di], xPow);
      }
      if (deriv === 0) return null;
      var mag = gfDiv(omegaVal, deriv);
      var byteIdx = n - 1 - pIdx;
      if (byteIdx < 0 || byteIdx >= n) return null;
      msg[byteIdx] ^= mag;
    }

    // Re-verify syndromes are zero
    for (var vi = 0; vi < ecLen; vi++) {
      var vs = 0;
      var vroot = EXP[vi];
      for (var vj = 0; vj < n; vj++) vs = gfMul(vs, vroot) ^ msg[vj];
      if (vs !== 0) return null;
    }
    return msg;
  }

  // Version 1-10 ECC Level M specs: [version, totalCodewords, ecPerBlock, [[blockCount, dataCodewords], ...], alignmentCenters]
  var VERSION_M_SPECS = [
    null,
    { v: 1, total: 26, ec: 10, groups: [[1, 16]], align: [] },
    { v: 2, total: 44, ec: 16, groups: [[1, 28]], align: [6, 18] },
    { v: 3, total: 70, ec: 26, groups: [[1, 44]], align: [6, 22] },
    { v: 4, total: 100, ec: 18, groups: [[2, 32]], align: [6, 26] },
    { v: 5, total: 134, ec: 24, groups: [[2, 43]], align: [6, 30] },
    { v: 6, total: 172, ec: 16, groups: [[4, 27]], align: [6, 34] },
    { v: 7, total: 196, ec: 18, groups: [[4, 31]], align: [6, 22, 38] },
    { v: 8, total: 242, ec: 22, groups: [[2, 38], [2, 39]], align: [6, 24, 42] },
    { v: 9, total: 292, ec: 22, groups: [[3, 36], [2, 37]], align: [6, 26, 46] },
    { v: 10, total: 346, ec: 26, groups: [[4, 43], [1, 44]], align: [6, 28, 50] }
  ];

  function totalDataBytesForSpec(spec) {
    var sum = 0;
    for (var i = 0; i < spec.groups.length; i++) {
      sum += spec.groups[i][0] * spec.groups[i][1];
    }
    return sum;
  }

  function stringToUtf8Bytes(str) {
    if (typeof TextEncoder !== "undefined") {
      return Array.from(new TextEncoder().encode(String(str)));
    }
    var utf8 = unescape(encodeURIComponent(String(str)));
    var arr = [];
    for (var i = 0; i < utf8.length; i++) arr.push(utf8.charCodeAt(i));
    return arr;
  }

  function utf8BytesToString(bytes) {
    if (typeof TextDecoder !== "undefined") {
      try {
        return new TextDecoder("utf-8", { fatal: true }).decode(new Uint8Array(bytes));
      } catch (e) {}
    }
    var s = "";
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    try {
      return decodeURIComponent(escape(s));
    } catch (e2) {
      return s;
    }
  }

  // Mask functions 0..7
  var MASK_FNS = [
    function (r, c) { return (r + c) % 2 === 0; },
    function (r) { return r % 2 === 0; },
    function (r, c) { return c % 3 === 0; },
    function (r, c) { return (r + c) % 3 === 0; },
    function (r, c) { return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0; },
    function (r, c) { return ((r * c) % 2) + ((r * c) % 3) === 0; },
    function (r, c) { return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0; },
    function (r, c) { return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0; }
  ];

  // Format bits table (ECC M = 00 -> data 00xxx, BCH(15,5) ^ 0x5412)
  function computeFormatBits(ecLevelBits, maskPattern) {
    var data = (ecLevelBits << 3) | maskPattern;
    var rem = data;
    for (var i = 0; i < 10; i++) {
      rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    }
    var bits = ((data << 10) | rem) ^ 0x5412;
    return bits;
  }

  // Precompute all 32 valid format codes (EC=00..11, mask=0..7)
  var VALID_FORMATS = [];
  (function initFormats() {
    // Format EC indicator bits: M=0 (00), L=1 (01), H=2 (10), Q=3 (11)
    for (var ec = 0; ec < 4; ec++) {
      for (var mask = 0; mask < 8; mask++) {
        VALID_FORMATS.push({
          ec: ec,
          mask: mask,
          bits: computeFormatBits(ec, mask)
        });
      }
    }
  })();

  function computeVersionBits(version) {
    var rem = version;
    for (var i = 0; i < 12; i++) {
      rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    }
    return (version << 12) | rem;
  }

  function buildFunctionGrid(version) {
    var size = 17 + version * 4;
    var isFunc = [];
    var modules = [];
    for (var r = 0; r < size; r++) {
      isFunc.push(new Uint8Array(size));
      modules.push(new Uint8Array(size));
    }

    function setFunc(rr, cc, val) {
      if (rr < 0 || cc < 0 || rr >= size || cc >= size) return;
      isFunc[rr][cc] = 1;
      modules[rr][cc] = val ? 1 : 0;
    }

    function drawFinder(top, left) {
      for (var dy = -1; dy <= 7; dy++) {
        for (var dx = -1; dx <= 7; dx++) {
          var r = top + dy;
          var c = left + dx;
          if (r < 0 || c < 0 || r >= size || c >= size) continue;
          var dist = Math.max(Math.abs(dx - 3), Math.abs(dy - 3));
          var dark = dist === 0 || dist === 1 || dist === 3;
          if (dx === -1 || dy === -1 || dx === 7 || dy === 7) dark = false;
          setFunc(r, c, dark);
        }
      }
    }

    drawFinder(0, 0);
    drawFinder(0, size - 7);
    drawFinder(size - 7, 0);

    // Timing patterns
    for (var t = 8; t < size - 8; t++) {
      setFunc(6, t, t % 2 === 0);
      setFunc(t, 6, t % 2 === 0);
    }

    // Alignment patterns
    var spec = VERSION_M_SPECS[version];
    var centers = spec.align;
    for (var i = 0; i < centers.length; i++) {
      for (var j = 0; j < centers.length; j++) {
        var ar = centers[i];
        var ac = centers[j];
        if ((i === 0 && j === 0) || (i === 0 && j === centers.length - 1) || (i === centers.length - 1 && j === 0)) {
          continue;
        }
        for (var dy = -2; dy <= 2; dy++) {
          for (var dx = -2; dx <= 2; dx++) {
            var d = Math.max(Math.abs(dx), Math.abs(dy));
            setFunc(ar + dy, ac + dx, d === 0 || d === 2);
          }
        }
      }
    }

    // Dark module + format reservation
    setFunc(size - 8, 8, true);
    for (var f = 0; f < 9; f++) {
      if (f !== 6) {
        isFunc[8][f] = 1;
        isFunc[f][8] = 1;
      }
    }
    for (var f2 = 0; f2 < 8; f2++) {
      isFunc[8][size - 1 - f2] = 1;
      if (f2 < 7) isFunc[size - 1 - f2][8] = 1;
    }

    // Version info for V7+
    if (version >= 7) {
      var vBits = computeVersionBits(version);
      for (var vi = 0; vi < 18; vi++) {
        var bit = ((vBits >>> vi) & 1) === 1;
        var a = Math.floor(vi / 3);
        var b = vi % 3;
        setFunc(size - 11 + b, a, bit);
        setFunc(a, size - 11 + b, bit);
      }
    }

    return { size: size, isFunc: isFunc, modules: modules };
  }

  function applyFormatBits(modules, isFunc, size, ecLevelBits, maskPattern) {
    var bits = computeFormatBits(ecLevelBits, maskPattern);
    for (var i = 0; i < 6; i++) {
      var b = ((bits >>> i) & 1) === 1 ? 1 : 0;
      modules[8][i] = b;
    }
    modules[8][7] = ((bits >>> 6) & 1);
    modules[8][8] = ((bits >>> 7) & 1);
    modules[7][8] = ((bits >>> 8) & 1);
    for (var j = 9; j < 15; j++) {
      modules[14 - j][8] = ((bits >>> j) & 1);
    }

    for (var k = 0; k < 8; k++) {
      modules[8][size - 1 - k] = ((bits >>> k) & 1);
    }
    for (var m = 8; m < 15; m++) {
      modules[size - 15 + m][8] = ((bits >>> m) & 1);
    }
    modules[size - 8][8] = 1;
  }

  function zigzagModuleCoords(size, isFunc) {
    var coords = [];
    var upward = true;
    for (var right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (var vert = 0; vert < size; vert++) {
        var r = upward ? (size - 1 - vert) : vert;
        for (var j = 0; j < 2; j++) {
          var c = right - j;
          if (!isFunc[r][c]) {
            coords.push([r, c]);
          }
        }
      }
      upward = !upward;
    }
    return coords;
  }

  function computePenaltyScore(modules, size) {
    var score = 0;
    // Rule 1: runs of 5+ same color
    for (var r = 0; r < size; r++) {
      var runColor = modules[r][0];
      var runLen = 1;
      for (var c = 1; c < size; c++) {
        if (modules[r][c] === runColor) {
          runLen++;
        } else {
          if (runLen >= 5) score += 3 + (runLen - 5);
          runColor = modules[r][c];
          runLen = 1;
        }
      }
      if (runLen >= 5) score += 3 + (runLen - 5);
    }
    for (var c2 = 0; c2 < size; c2++) {
      var runColor2 = modules[0][c2];
      var runLen2 = 1;
      for (var r2 = 1; r2 < size; r2++) {
        if (modules[r2][c2] === runColor2) {
          runLen2++;
        } else {
          if (runLen2 >= 5) score += 3 + (runLen2 - 5);
          runColor2 = modules[r2][c2];
          runLen2 = 1;
        }
      }
      if (runLen2 >= 5) score += 3 + (runLen2 - 5);
    }
    // Rule 2: 2x2 blocks
    for (var r3 = 0; r3 < size - 1; r3++) {
      for (var c3 = 0; c3 < size - 1; c3++) {
        var v = modules[r3][c3];
        if (v === modules[r3][c3 + 1] && v === modules[r3 + 1][c3] && v === modules[r3 + 1][c3 + 1]) {
          score += 3;
        }
      }
    }
    // Rule 3: 1:1:3:1:1 patterns
    var pA = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0];
    var pB = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1];
    for (var r4 = 0; r4 < size; r4++) {
      for (var c4 = 0; c4 <= size - 11; c4++) {
        var m1 = true, m2 = true, m3 = true, m4 = true;
        for (var k = 0; k < 11; k++) {
          if (modules[r4][c4 + k] !== pA[k]) m1 = false;
          if (modules[r4][c4 + k] !== pB[k]) m2 = false;
          if (modules[c4 + k][r4] !== pA[k]) m3 = false;
          if (modules[c4 + k][r4] !== pB[k]) m4 = false;
        }
        if (m1 || m2) score += 40;
        if (m3 || m4) score += 40;
      }
    }
    // Rule 4: dark ratio
    var darkCount = 0;
    for (var r5 = 0; r5 < size; r5++) {
      for (var c5 = 0; c5 < size; c5++) {
        if (modules[r5][c5]) darkCount++;
      }
    }
    var pct = (darkCount * 100) / (size * size);
    score += Math.floor(Math.abs(pct - 50) / 5) * 10;
    return score;
  }

  function encodeQR(text) {
    var payloadBytes = stringToUtf8Bytes(text);
    var spec = null;
    for (var v = 1; v < VERSION_M_SPECS.length; v++) {
      var candidate = VERSION_M_SPECS[v];
      var capBytes = totalDataBytesForSpec(candidate);
      var headerBits = 4 + (v <= 9 ? 8 : 16);
      if (headerBits + payloadBytes.length * 8 <= capBytes * 8) {
        spec = candidate;
        break;
      }
    }
    if (!spec) {
      throw new Error("QR payload is too long for Versions 1–10.");
    }

    var totalDataCap = totalDataBytesForSpec(spec);
    var bits = [];
    function pushBits(val, len) {
      for (var i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
    }

    // Mode 0100 (Byte), Char count (8 bits for V1-9, 16 bits for V10)
    pushBits(4, 4);
    pushBits(payloadBytes.length, spec.v <= 9 ? 8 : 16);
    for (var b = 0; b < payloadBytes.length; b++) {
      pushBits(payloadBytes[b], 8);
    }

    // Terminator up to 4 bits
    var remBits = totalDataCap * 8 - bits.length;
    pushBits(0, Math.min(4, remBits));
    while (bits.length % 8 !== 0) bits.push(0);

    var dataBytes = [];
    for (var idx = 0; idx < bits.length; idx += 8) {
      var byteVal = 0;
      for (var bit = 0; bit < 8; bit++) byteVal = (byteVal << 1) | bits[idx + bit];
      dataBytes.push(byteVal);
    }
    var padToggle = 0;
    while (dataBytes.length < totalDataCap) {
      dataBytes.push(padToggle === 0 ? 0xec : 0x11);
      padToggle ^= 1;
    }

    // Split into RS blocks and interleave
    var blocks = [];
    var eccBlocks = [];
    var cursor = 0;
    var maxDataLen = 0;
    for (var g = 0; g < spec.groups.length; g++) {
      var count = spec.groups[g][0];
      var dLen = spec.groups[g][1];
      if (dLen > maxDataLen) maxDataLen = dLen;
      for (var bc = 0; bc < count; bc++) {
        var blk = new Uint8Array(dataBytes.slice(cursor, cursor + dLen));
        cursor += dLen;
        blocks.push(blk);
        eccBlocks.push(rsComputeRemainder(blk, spec.ec));
      }
    }

    var allCodewords = [];
    for (var col = 0; col < maxDataLen; col++) {
      for (var bi = 0; bi < blocks.length; bi++) {
        if (col < blocks[bi].length) allCodewords.push(blocks[bi][col]);
      }
    }
    for (var ecol = 0; ecol < spec.ec; ecol++) {
      for (var ebi = 0; ebi < eccBlocks.length; ebi++) {
        allCodewords.push(eccBlocks[ebi][ecol]);
      }
    }

    var allBits = [];
    for (var cw = 0; cw < allCodewords.length; cw++) {
      var w = allCodewords[cw];
      for (var wb = 7; wb >= 0; wb--) allBits.push((w >>> wb) & 1);
    }

    var grid = buildFunctionGrid(spec.v);
    var size = grid.size;
    var coords = zigzagModuleCoords(size, grid.isFunc);

    var bestMask = 0;
    var bestScore = Infinity;
    var bestModules = null;

    for (var maskId = 0; maskId < 8; maskId++) {
      var modCopy = grid.modules.map(function (row) { return new Uint8Array(row); });
      var maskFn = MASK_FNS[maskId];
      for (var ci = 0; ci < coords.length; ci++) {
        var r = coords[ci][0];
        var c = coords[ci][1];
        var dataBit = ci < allBits.length ? allBits[ci] : 0;
        modCopy[r][c] = dataBit ^ (maskFn(r, c) ? 1 : 0);
      }
      // ECC Level M indicator bits = 0 (00)
      applyFormatBits(modCopy, grid.isFunc, size, 0, maskId);
      var penalty = computePenaltyScore(modCopy, size);
      if (penalty < bestScore) {
        bestScore = penalty;
        bestMask = maskId;
        bestModules = modCopy;
      }
    }

    return {
      version: spec.v,
      size: size,
      mask: bestMask,
      modules: bestModules
    };
  }

  function qrToSvg(qr, quietModules) {
    var quiet = typeof quietModules === "number" ? quietModules : 4;
    var dim = qr.size + quiet * 2;
    var paths = [];
    for (var r = 0; r < qr.size; r++) {
      for (var c = 0; c < qr.size; c++) {
        if (qr.modules[r][c]) {
          paths.push("M" + (c + quiet) + "," + (r + quiet) + "h1v1h-1z");
        }
      }
    }
    return (
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + dim + " " + dim + '" shape-rendering="crispEdges">' +
      '<rect width="' + dim + '" height="' + dim + '" fill="#ffffff"/>' +
      '<path d="' + paths.join("") + '" fill="#082f49"/>' +
      "</svg>"
    );
  }

  function drawQrToCanvas(qr, canvas, pxSize, darkColor) {
    var quiet = 4;
    var total = qr.size + quiet * 2;
    var scale = Math.max(2, Math.floor((pxSize || 260) / total));
    var outDim = total * scale;
    canvas.width = outDim;
    canvas.height = outDim;
    var ctx = canvas.getContext("2d");
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, outDim, outDim);
    ctx.fillStyle = darkColor || "#082f49";
    for (var r = 0; r < qr.size; r++) {
      for (var c = 0; c < qr.size; c++) {
        if (qr.modules[r][c]) {
          ctx.fillRect((c + quiet) * scale, (r + quiet) * scale, scale, scale);
        }
      }
    }
  }

  /* -----------------------------------------------------------
   * QR Decoder from RGBA ImageData (Supports Versions 1–10 ECC M)
   * Works cleanly on uploaded PNG/JPG screenshots AND webcam frames
   * ----------------------------------------------------------- */
  function toGrayscale(rgba, width, height) {
    var gray = new Uint8Array(width * height);
    for (var i = 0, p = 0; i < gray.length; i++, p += 4) {
      gray[i] = (rgba[p] * 77 + rgba[p + 1] * 150 + rgba[p + 2] * 29) >> 8;
    }
    return gray;
  }

  function binarizeGlobalAndAdaptive(gray, width, height, pass) {
    var out = new Uint8Array(width * height);
    if (pass === 0) {
      // Adaptive mean thresholding via integral image
      var integral = new Int32Array((width + 1) * (height + 1));
      for (var y = 0; y < height; y++) {
        var rowSum = 0;
        var base = y * width;
        var iRow = (y + 1) * (width + 1);
        var prevRow = y * (width + 1);
        for (var x = 0; x < width; x++) {
          rowSum += gray[base + x];
          integral[iRow + x + 1] = integral[prevRow + x + 1] + rowSum;
        }
      }
      var rad = Math.max(8, Math.floor(Math.min(width, height) / 14));
      for (var y2 = 0; y2 < height; y2++) {
        var y0 = Math.max(0, y2 - rad);
        var y1 = Math.min(height - 1, y2 + rad);
        for (var x2 = 0; x2 < width; x2++) {
          var x0 = Math.max(0, x2 - rad);
          var x1 = Math.min(width - 1, x2 + rad);
          var area = (y1 - y0 + 1) * (x1 - x0 + 1);
          var sum =
            integral[(y1 + 1) * (width + 1) + (x1 + 1)] -
            integral[y0 * (width + 1) + (x1 + 1)] -
            integral[(y1 + 1) * (width + 1) + x0] +
            integral[y0 * (width + 1) + x0];
          out[y2 * width + x2] = gray[y2 * width + x2] * area < sum * 0.92 ? 1 : 0;
        }
      }
      return out;
    }

    // Otsu global threshold fallback
    var hist = new Int32Array(256);
    for (var k = 0; k < gray.length; k++) hist[gray[k]]++;
    var total = gray.length;
    var sumAll = 0;
    for (var t = 0; t < 256; t++) sumAll += t * hist[t];
    var sumB = 0;
    var wB = 0;
    var maxVar = -1;
    var thresh = 128;
    for (var tt = 0; tt < 256; tt++) {
      wB += hist[tt];
      if (wB === 0) continue;
      var wF = total - wB;
      if (wF === 0) break;
      sumB += tt * hist[tt];
      var mB = sumB / wB;
      var mF = (sumAll - sumB) / wF;
      var between = wB * wF * (mB - mF) * (mB - mF);
      if (between > maxVar) {
        maxVar = between;
        thresh = tt;
      }
    }
    for (var m = 0; m < gray.length; m++) {
      out[m] = gray[m] <= thresh ? 1 : 0;
    }
    return out;
  }

  function matchFinderRatio(counts) {
    var total = counts[0] + counts[1] + counts[2] + counts[3] + counts[4];
    if (total < 7) return false;
    var mod = total / 7.0;
    var tol = mod * 0.52;
    return (
      Math.abs(counts[0] - mod) < tol &&
      Math.abs(counts[1] - mod) < tol &&
      Math.abs(counts[2] - 3 * mod) < 3 * tol &&
      Math.abs(counts[3] - mod) < tol &&
      Math.abs(counts[4] - mod) < tol
    );
  }

  function checkVerticalFinder(bin, width, height, cx, cy, estMod) {
    var counts = [0, 0, 0, 0, 0];
    var y = cy;
    while (y >= 0 && bin[y * width + cx]) { counts[2]++; y--; }
    if (y < 0) return null;
    while (y >= 0 && !bin[y * width + cx]) { counts[1]++; y--; }
    if (y < 0) return null;
    while (y >= 0 && bin[y * width + cx]) { counts[0]++; y--; }

    var y2 = cy + 1;
    while (y2 < height && bin[y2 * width + cx]) { counts[2]++; y2++; }
    if (y2 >= height) return null;
    while (y2 < height && !bin[y2 * width + cx]) { counts[3]++; y2++; }
    if (y2 >= height) return null;
    while (y2 < height && bin[y2 * width + cx]) { counts[4]++; y2++; }

    if (!matchFinderRatio(counts)) return null;
    var tot = counts[0] + counts[1] + counts[2] + counts[3] + counts[4];
    if (Math.abs(tot - estMod * 7) > estMod * 2.5) return null;
    var centerY = (y2 - counts[4] - counts[3] - counts[2] / 2);
    return { cy: centerY, mod: tot / 7 };
  }

  function findFinderPatterns(bin, width, height) {
    var candidates = [];
    var step = Math.max(1, Math.floor(Math.min(width, height) / 140));

    for (var y = 0; y < height; y += step) {
      var counts = [0, 0, 0, 0, 0];
      var state = 0;
      var rowOffset = y * width;

      for (var x = 0; x < width; x++) {
        var dark = bin[rowOffset + x] === 1;
        if (dark) {
          if ((state & 1) === 1) state++;
          counts[state]++;
        } else {
          if ((state & 1) === 0) {
            if (state === 4) {
              if (matchFinderRatio(counts)) {
                var tot = counts[0] + counts[1] + counts[2] + counts[3] + counts[4];
                var cx = x - counts[4] - counts[3] - counts[2] / 2;
                var estMod = tot / 7;
                var vCheck = checkVerticalFinder(bin, width, height, Math.round(cx), y, estMod);
                if (vCheck) {
                  var avgMod = (estMod + vCheck.mod) / 2;
                  var merged = false;
                  for (var ci = 0; ci < candidates.length; ci++) {
                    var p = candidates[ci];
                    if (Math.hypot(p.x - cx, p.y - vCheck.cy) < avgMod * 3 && Math.abs(p.mod - avgMod) < Math.max(3, avgMod)) {
                      var n = p.count;
                      p.x = (p.x * n + cx) / (n + 1);
                      p.y = (p.y * n + vCheck.cy) / (n + 1);
                      p.mod = (p.mod * n + avgMod) / (n + 1);
                      p.count = n + 1;
                      merged = true;
                      break;
                    }
                  }
                  if (!merged) {
                    candidates.push({ x: cx, y: vCheck.cy, mod: avgMod, count: 1 });
                  }
                }
              }
              counts[0] = counts[2];
              counts[1] = counts[3];
              counts[2] = counts[4];
              counts[3] = 1;
              counts[4] = 0;
              state = 3;
            } else {
              state++;
              counts[state]++;
            }
          } else {
            counts[state]++;
          }
        }
      }
    }

    candidates.sort(function (a, b) { return b.count - a.count; });
    return candidates;
  }

  function orderThreeFinders(pts) {
    // Identify TL (90-deg corner), TR, and BL so TL->BL x TL->TR > 0
    var d01 = Math.hypot(pts[0].x - pts[1].x, pts[0].y - pts[1].y);
    var d12 = Math.hypot(pts[1].x - pts[2].x, pts[1].y - pts[2].y);
    var d02 = Math.hypot(pts[0].x - pts[2].x, pts[0].y - pts[2].y);
    var tl, a, b;
    if (d12 >= d01 && d12 >= d02) { tl = pts[0]; a = pts[1]; b = pts[2]; }
    else if (d02 >= d01 && d02 >= d12) { tl = pts[1]; a = pts[0]; b = pts[2]; }
    else { tl = pts[2]; a = pts[0]; b = pts[1]; }

    // Cross product of (a - tl) x (b - tl) > 0 => b is CW from a (in screen coords y-down, TR->BL is CW so (TR-TL)x(BL-TL) > 0)
    var cross = (a.x - tl.x) * (b.y - tl.y) - (a.y - tl.y) * (b.x - tl.x);
    return cross > 0 ? { tl: tl, tr: a, bl: b } : { tl: tl, tr: b, bl: a };
  }

  function decodeMatrixModules(matrix, size) {
    // Read 15 format bits around TL finder
    var fmt1 = 0;
    for (var i = 0; i < 6; i++) fmt1 |= (matrix[8][i] << i);
    fmt1 |= (matrix[8][7] << 6);
    fmt1 |= (matrix[8][8] << 7);
    fmt1 |= (matrix[7][8] << 8);
    for (var j = 9; j < 15; j++) fmt1 |= (matrix[14 - j][8] << j);

    var fmt2 = 0;
    for (var k = 0; k < 8; k++) fmt2 |= (matrix[8][size - 1 - k] << k);
    for (var m = 8; m < 15; m++) fmt2 |= (matrix[size - 15 + m][8] << m);

    function hamming(a, b) {
      var x = a ^ b;
      var cnt = 0;
      while (x) { cnt += x & 1; x >>>= 1; }
      return cnt;
    }

    var bestFmt = null;
    var bestDist = 99;
    for (var fi = 0; fi < VALID_FORMATS.length; fi++) {
      var cand = VALID_FORMATS[fi];
      var d1 = hamming(fmt1, cand.bits);
      var d2 = hamming(fmt2, cand.bits);
      var d = Math.min(d1, d2);
      if (d < bestDist) {
        bestDist = d;
        bestFmt = cand;
      }
    }
    if (!bestFmt || bestDist > 3 || bestFmt.ec !== 0) return null; // EC Level M = 0

    var version = Math.round((size - 17) / 4);
    if (version < 1 || version >= VERSION_M_SPECS.length) return null;
    var spec = VERSION_M_SPECS[version];
    var grid = buildFunctionGrid(version);
    var coords = zigzagModuleCoords(size, grid.isFunc);
    var maskFn = MASK_FNS[bestFmt.mask];

    var rawBits = [];
    for (var ci = 0; ci < coords.length; ci++) {
      var rr = coords[ci][0];
      var cc = coords[ci][1];
      rawBits.push(matrix[rr][cc] ^ (maskFn(rr, cc) ? 1 : 0));
    }

    var totalBytes = spec.total;
    if (rawBits.length < totalBytes * 8) return null;
    var codewords = new Uint8Array(totalBytes);
    for (var bi = 0; bi < totalBytes; bi++) {
      var bv = 0;
      for (var bit = 0; bit < 8; bit++) bv = (bv << 1) | rawBits[bi * 8 + bit];
      codewords[bi] = bv;
    }

    // De-interleave blocks
    var blockLens = [];
    for (var g = 0; g < spec.groups.length; g++) {
      for (var cnt = 0; cnt < spec.groups[g][0]; cnt++) {
        blockLens.push(spec.groups[g][1]);
      }
    }
    var numBlocks = blockLens.length;
    var maxD = Math.max.apply(null, blockLens);
    var recBlocks = blockLens.map(function (dl) { return new Uint8Array(dl + spec.ec); });

    var ptr = 0;
    for (var col = 0; col < maxD; col++) {
      for (var b = 0; b < numBlocks; b++) {
        if (col < blockLens[b]) recBlocks[b][col] = codewords[ptr++];
      }
    }
    for (var ec = 0; ec < spec.ec; ec++) {
      for (var b2 = 0; b2 < numBlocks; b2++) {
        recBlocks[b2][blockLens[b2] + ec] = codewords[ptr++];
      }
    }

    // RS decode each block
    var dataOut = [];
    for (var b3 = 0; b3 < numBlocks; b3++) {
      var fixed = rsDecodeBlock(recBlocks[b3], spec.ec);
      if (!fixed) return null;
      for (var di = 0; di < blockLens[b3]; di++) dataOut.push(fixed[di]);
    }

    // Parse data bitstream
    var dBits = [];
    for (var db = 0; db < dataOut.length; db++) {
      for (var dbi = 7; dbi >= 0; dbi--) dBits.push((dataOut[db] >>> dbi) & 1);
    }
    var pos = 0;
    function readBits(len) {
      if (pos + len > dBits.length) return -1;
      var v = 0;
      for (var k = 0; k < len; k++) v = (v << 1) | dBits[pos++];
      return v;
    }

    var outBytes = [];
    while (pos + 4 <= dBits.length) {
      var mode = readBits(4);
      if (mode === 0) break;
      if (mode === 4) {
        var countLen = version <= 9 ? 8 : 16;
        var count = readBits(countLen);
        if (count < 0) return null;
        for (var ci2 = 0; ci2 < count; ci2++) {
          var ch = readBits(8);
          if (ch < 0) return null;
          outBytes.push(ch);
        }
      } else {
        return null;
      }
    }
    return utf8BytesToString(outBytes);
  }

  function decodeFromBinary(bin, width, height) {
    var finders = findFinderPatterns(bin, width, height);
    if (finders.length < 3) return null;

    // Try top candidate triples (usually 0,1,2)
    var maxTry = Math.min(finders.length, 5);
    for (var i = 0; i < maxTry - 2; i++) {
      for (var j = i + 1; j < maxTry - 1; j++) {
        for (var k = j + 1; k < maxTry; k++) {
          var ordered = orderThreeFinders([finders[i], finders[j], finders[k]]);
          var avgMod = (ordered.tl.mod + ordered.tr.mod + ordered.bl.mod) / 3;
          if (avgMod < 1.2) continue;

          var topDist = Math.hypot(ordered.tr.x - ordered.tl.x, ordered.tr.y - ordered.tl.y);
          var leftDist = Math.hypot(ordered.bl.x - ordered.tl.x, ordered.bl.y - ordered.tl.y);
          var estDim = Math.round(((topDist + leftDist) / 2) / avgMod) + 7;
          var estVer = Math.max(1, Math.min(10, Math.round((estDim - 17) / 4)));

          for (var dv = -1; dv <= 1; dv++) {
            var ver = estVer + dv;
            if (ver < 1 || ver > 10) continue;
            var size = 17 + ver * 4;
            var matrix = [];
            var span = size - 7;
            var vxX = (ordered.tr.x - ordered.tl.x) / span;
            var vxY = (ordered.tr.y - ordered.tl.y) / span;
            var vyX = (ordered.bl.x - ordered.tl.x) / span;
            var vyY = (ordered.bl.y - ordered.tl.y) / span;

            for (var r = 0; r < size; r++) {
              var rowArr = new Uint8Array(size);
              for (var c = 0; c < size; c++) {
                var sx = Math.round(ordered.tl.x + (c - 3) * vxX + (r - 3) * vyX);
                var sy = Math.round(ordered.tl.y + (c - 3) * vxY + (r - 3) * vyY);
                if (sx >= 0 && sy >= 0 && sx < width && sy < height) {
                  rowArr[c] = bin[sy * width + sx];
                }
              }
              matrix.push(rowArr);
            }
            var decoded = decodeMatrixModules(matrix, size);
            if (decoded !== null) return decoded;
          }
        }
      }
    }
    return null;
  }

  function decodeImageData(imageData) {
    if (!imageData || !imageData.data || !imageData.width || !imageData.height) return null;
    var gray = toGrayscale(imageData.data, imageData.width, imageData.height);
    for (var pass = 0; pass < 2; pass++) {
      var bin = binarizeGlobalAndAdaptive(gray, imageData.width, imageData.height, pass);
      var result = decodeFromBinary(bin, imageData.width, imageData.height);
      if (result !== null) return result;
    }
    return null;
  }

  var api = {
    encode: encodeQR,
    toSVG: qrToSvg,
    drawToCanvas: drawQrToCanvas,
    decodeImageData: decodeImageData
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    rootScope.UTQR = api;
  }
})(typeof window !== "undefined" ? window : globalThis);
