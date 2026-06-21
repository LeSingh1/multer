/* eslint-env mocha */

'use strict'

var assert = require('assert')
var stream = require('stream')
var path = require('path')
var fs = require('fs')

var temp = require('fs-temp')
var rimraf = require('rimraf')
var multer = require('../')

// Build a raw multipart body with a specific filename so we bypass
// form-data's automatic path-stripping.
function makeMultipartBody (fieldname, filename, content, boundary) {
  boundary = boundary || 'testboundary99887766'
  var lines = [
    '--' + boundary,
    'Content-Disposition: form-data; name="' + fieldname + '"; filename="' + filename + '"',
    'Content-Type: application/octet-stream',
    '',
    content,
    '--' + boundary + '--',
    ''
  ]
  return { body: lines.join('\r\n'), boundary: boundary }
}

function submitRaw (parser, body, boundary, cb) {
  var req = new stream.PassThrough()
  req.headers = {
    'content-type': 'multipart/form-data; boundary=' + boundary,
    'content-length': Buffer.byteLength(body)
  }
  req.end(body)
  parser(req, null, function (err) {
    cb(err, req)
  })
}

describe('Disk Storage — path traversal protection', function () {
  var uploadDir

  beforeEach(function (done) {
    temp.mkdir(function (err, dir) {
      if (err) return done(err)
      uploadDir = dir
      done()
    })
  })

  afterEach(function (done) {
    rimraf(uploadDir, done)
  })

  function makeUpload (opts) {
    // A filename function that passes the originalname straight through,
    // which is a common (if naive) pattern shown in many tutorials.
    return multer({
      preservePath: opts && opts.preservePath,
      storage: multer.diskStorage({
        destination: uploadDir,
        filename: function (req, file, cb) {
          cb(null, file.originalname)
        }
      })
    })
  }

  it('should write a normal file inside the upload directory', function (done) {
    var upload = makeUpload()
    var mp = makeMultipartBody('file', 'hello.txt', 'hello world')

    submitRaw(upload.single('file'), mp.body, mp.boundary, function (err, req) {
      assert.ifError(err)
      assert.ok(req.file, 'req.file should be set')
      assert.strictEqual(req.file.originalname, 'hello.txt')
      assert.ok(
        req.file.path.startsWith(uploadDir + path.sep),
        'file should be inside uploadDir'
      )
      done()
    })
  })

  it('should reject a filename with relative path traversal (../)', function (done) {
    // With preservePath:true busboy keeps the ../  prefix intact.
    var upload = makeUpload({ preservePath: true })
    var mp = makeMultipartBody('file', '../escape.txt', 'evil')

    submitRaw(upload.single('file'), mp.body, mp.boundary, function (err, req) {
      assert.ok(err, 'should have received an error')
      assert.strictEqual(err.code, 'DANGEROUS_FILENAME')
      // The file must NOT exist outside uploadDir
      var escapedPath = path.resolve(uploadDir, '../escape.txt')
      assert.strictEqual(
        fs.existsSync(escapedPath),
        false,
        'file must not have been written outside uploadDir'
      )
      done()
    })
  })

  it('should reject a filename with deep relative path traversal (../../)', function (done) {
    var upload = makeUpload({ preservePath: true })
    var mp = makeMultipartBody('file', '../../deep-escape.txt', 'evil')

    submitRaw(upload.single('file'), mp.body, mp.boundary, function (err) {
      assert.ok(err, 'should have received an error')
      assert.strictEqual(err.code, 'DANGEROUS_FILENAME')
      done()
    })
  })

  it('should reject a deep relative path traversal (../../../)', function (done) {
    var upload = makeUpload({ preservePath: true })
    var mp = makeMultipartBody('file', '../../../very-deep-escape.txt', 'evil')

    submitRaw(upload.single('file'), mp.body, mp.boundary, function (err) {
      assert.ok(err, 'should have received an error')
      assert.strictEqual(err.code, 'DANGEROUS_FILENAME')
      done()
    })
  })

  it('should allow subdirectory paths that remain inside uploadDir', function (done) {
    var subDir = path.join(uploadDir, 'subdir')
    fs.mkdirSync(subDir)

    var upload = multer({
      preservePath: true,
      storage: multer.diskStorage({
        destination: uploadDir,
        filename: function (req, file, cb) {
          cb(null, file.originalname)
        }
      })
    })

    var mp = makeMultipartBody('file', 'subdir/nested.txt', 'ok')

    submitRaw(upload.single('file'), mp.body, mp.boundary, function (err, req) {
      assert.ifError(err)
      assert.ok(req.file, 'req.file should be set')
      assert.ok(
        req.file.path.startsWith(uploadDir + path.sep),
        'file should remain inside uploadDir'
      )
      done()
    })
  })
})
