// Annotated test file for javascript-aws-cdk-s3-public-access. Deliberately vulnerable: do not run.
import * as cdk from "aws-cdk-lib";
import * as s3 from "aws-cdk-lib/aws-s3";
import { Bucket, BlockPublicAccess } from "aws-cdk-lib/aws-s3";

export class StorageStack extends cdk.Stack {
  constructor(scope: cdk.App, id: string) {
    super(scope, id);

    // ruleid: javascript-aws-cdk-s3-public-access
    new s3.Bucket(this, "Assets", { publicReadAccess: true, blockPublicAccess: BlockPublicAccess.BLOCK_ACLS });

    const uploads = new Bucket(this, "Uploads", { encryption: s3.BucketEncryption.S3_MANAGED });
    // ruleid: javascript-aws-cdk-s3-public-access
    uploads.grantPublicAccess("public/*");

    // ok: javascript-aws-cdk-s3-public-access
    new s3.Bucket(this, "Private", { blockPublicAccess: BlockPublicAccess.BLOCK_ALL, enforceSSL: true });

    // ok: javascript-aws-cdk-s3-public-access
    new Bucket(this, "Logs", { publicReadAccess: false });

    // ok: javascript-aws-cdk-s3-public-access
    uploads.grantRead(new cdk.aws_iam.AccountRootPrincipal());
  }
}

// ---- More shapes

// ---- aws
// ruleid: javascript-aws-cdk-s3-public-access
new s3.Bucket(this, "Site", { publicReadAccess: true });
// ok: javascript-aws-cdk-s3-public-access
new s3.Bucket(this, "Private", { blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL });
