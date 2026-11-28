-- A DENIED / HIDDEN sign-in verification stays called out until a person records how it was
-- handled. Additive: three nullable columns, existing rows start unhandled.
ALTER TABLE "WardenSignInVerify" ADD COLUMN "handledAt" TIMESTAMP(3);
ALTER TABLE "WardenSignInVerify" ADD COLUMN "handledBy" TEXT;
ALTER TABLE "WardenSignInVerify" ADD COLUMN "handledNote" TEXT;
