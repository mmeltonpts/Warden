-- Self-service password change and session idle timeout (security review S5). Additive: three
-- nullable/defaulted columns. Existing accounts start with mustChangePassword = false; existing
-- sessions have no lastSeenAt and are measured from createdAt, so one idle > 12 h is signed out.
ALTER TABLE "WardenUser" ADD COLUMN "mustChangePassword" BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE "WardenUser" ADD COLUMN "passwordChangedAt" TIMESTAMP(3);
ALTER TABLE "WardenSession" ADD COLUMN "lastSeenAt" TIMESTAMP(3);
