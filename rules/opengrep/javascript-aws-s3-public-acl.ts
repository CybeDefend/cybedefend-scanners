// Annotated test file for javascript-aws-s3-public-acl. Deliberately vulnerable: do not run.
import { S3Client, PutObjectCommand, CreateBucketCommand, CopyObjectCommand } from "@aws-sdk/client-s3";
import { Upload } from "@aws-sdk/lib-storage";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import AWS from "aws-sdk";

const s3 = new S3Client({ region: "eu-west-1" });
const legacy = new AWS.S3();

export async function uploadAvatar(key: string, body: Buffer) {
  // ruleid: javascript-aws-s3-public-acl
  await s3.send(new PutObjectCommand({ Bucket: "uploads", Key: key, Body: body, ACL: "public-read" }));
}

export async function createBucket() {
  // ruleid: javascript-aws-s3-public-acl
  await s3.send(new CreateBucketCommand({ Bucket: "shared", ACL: "public-read-write" }));
}

export async function copy(src: string, dst: string) {
  // ruleid: javascript-aws-s3-public-acl
  await s3.send(new CopyObjectCommand({ Bucket: "b", CopySource: src, Key: dst, ACL: "authenticated-read" }));
}

export function legacyPut(key: string, body: Buffer) {
  // ruleid: javascript-aws-s3-public-acl
  return legacy.putObject({ Bucket: "exports", Key: key, Body: body, ACL: "public-read" }).promise();
}

export function legacyUpload(key: string, body: Buffer) {
  // ruleid: javascript-aws-s3-public-acl
  return legacy.upload({ Bucket: "exports", Key: key, Body: body, ACL: "public-read" }).promise();
}

export async function multipart(key: string, stream) {
  // ruleid: javascript-aws-s3-public-acl
  const upload = new Upload({ client: s3, params: { Bucket: "media", Key: key, Body: stream, ACL: "public-read" } });
  await upload.done();
}

export async function privateUpload(key: string, body: Buffer) {
  // ok: javascript-aws-s3-public-acl
  await s3.send(new PutObjectCommand({ Bucket: "uploads", Key: key, Body: body, ACL: "private" }));
}

export async function ownerControl(key: string, body: Buffer) {
  // ok: javascript-aws-s3-public-acl
  await s3.send(new PutObjectCommand({ Bucket: "uploads", Key: key, Body: body, ACL: "bucket-owner-full-control" }));
}

export async function noAcl(key: string, body: Buffer) {
  // ok: javascript-aws-s3-public-acl
  await s3.send(new PutObjectCommand({ Bucket: "uploads", Key: key, Body: body }));
  return getSignedUrl(s3, new PutObjectCommand({ Bucket: "uploads", Key: key }), { expiresIn: 300 });
}

// ---- More shapes
import * as s3 from "aws-cdk-lib/aws-s3";
import { S3Client, PutObjectCommand, PutBucketAclCommand } from "@aws-sdk/client-s3";

// ruleid: javascript-aws-s3-public-acl
await client.send(new PutObjectCommand({ Bucket: b, Key: k2, Body: body, ACL: "public-read" }));
// ok: javascript-aws-s3-public-acl
await client.send(new PutObjectCommand({ Bucket: b, Key: k2, Body: body, ACL: "private" }));
