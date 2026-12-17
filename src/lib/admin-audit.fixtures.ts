/**
 * Admin-rights audit test fixtures: real GAM 7 output headers with invented values. Shared by
 * admin-audit.test.ts and scan-admins.test.ts. Not a test file itself, so importing it does not run
 * one suite inside another.
 */
// Real GAM 7 headers (print admins / print adminroles privileges / print group-members recursive /
// print users fields … / report token user). Every value is invented: example.org, made-up people,
// TEST-NET addresses.
export const ADMINS_HEADER =
  'roleAssignmentId,roleId,role,assignedTo,assignedToUser,assignedToGroup,assignedToServiceAccount,assignedToUnknown,scopeType,orgUnitId,orgUnit,expirationDetails.expireTime';
export const ROLES_HEADER =
  'roleId,roleName,roleDescription,isSuperAdminRole,isSystemRole,rolePrivileges,rolePrivileges.0.privilegeName,rolePrivileges.0.serviceId,rolePrivileges.1.privilegeName,rolePrivileges.1.serviceId,rolePrivileges.2.privilegeName,rolePrivileges.2.serviceId';
export const MEMBERS_HEADER = 'group,type,role,status,email,level,subgroup';
export const USERS_HEADER =
  'primaryEmail,suspended,suspensionReason,suspensionTime,isAdmin,isDelegatedAdmin,isEnrolledIn2Sv,isEnforcedIn2Sv,lastLoginTime,creationTime,orgUnitPath';
export const TOKEN_HEADER =
  'name,actor.email,actor.profileId,app_name,client_id,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,scope';

const SVC = '00haapch16h1ysv';
export const ADMINS = [
  ADMINS_HEADER,
  'a1,r-super,_SEED_ADMIN_ROLE,101,it.lead@example.org,,,False,CUSTOMER,,,',
  'a2,r-super,_SEED_ADMIN_ROLE,102,shared.ops@example.org,,,False,CUSTOMER,,,',
  'a3,r-helpdesk,_HELP_DESK_ADMIN_ROLE,103,,helpdesk-admins@example.org,,False,CUSTOMER,,,',
  'a4,r-gcds,_GCDS_DIRECTORY_MANAGEMENT_ROLE,104,,,dir-sync@example-project.iam.gserviceaccount.com,False,CUSTOMER,,,',
  'a5,r-ldap,Secure LDAP reader,105,,,,True,CUSTOMER,,,',
  'a6,r-ou,Building Tech,106,tech.east@example.org,,,False,ORG_UNIT,03abc,/Schools/East,2027-01-31T00:00:00Z',
  'a7,r-custom,Broad custom admin,107,dana.example@example.org,,,False,CUSTOMER,,,'
].join('\n');
export const ROLES = [
  ROLES_HEADER,
  `r-super,_SEED_ADMIN_ROLE,Super Admin,True,True,1,SUPER_ADMIN,${SVC},,,,`,
  `r-helpdesk,_HELP_DESK_ADMIN_ROLE,Help Desk Admin,False,True,2,USERS_RETRIEVE,${SVC},USERS_RESET_PASSWORD,${SVC},,`,
  `r-gcds,_GCDS_DIRECTORY_MANAGEMENT_ROLE,Directory sync,False,True,3,USERS_ALL,${SVC},GROUPS_ALL,${SVC},ORGANIZATION_UNITS_ALL,${SVC}`,
  `r-ldap,Secure LDAP reader,,False,False,1,USERS_RETRIEVE,${SVC},,,,`,
  `r-ou,Building Tech,,False,False,2,USERS_ALL,${SVC},MANAGE_DEVICES,${SVC},,`,
  `r-custom,Broad custom admin,"Nearly everything",False,False,3,DOMAIN_MANAGEMENT,${SVC},SECURITY_SETTINGS,${SVC},USERS_ALL,${SVC}`
].join('\n');
export const HELPDESK_MEMBERS = [
  MEMBERS_HEADER,
  'helpdesk-admins@example.org,USER,MEMBER,ACTIVE,pat.example@example.org,1,helpdesk-admins@example.org',
  'helpdesk-admins@example.org,GROUP,MEMBER,ACTIVE,tier1-desk@example.org,1,helpdesk-admins@example.org',
  'helpdesk-admins@example.org,USER,MEMBER,ACTIVE,lee.sample@example.org,2,tier1-desk@example.org'
].join('\n');
export const USERS = [
  USERS_HEADER,
  'it.lead@example.org,False,,,True,False,True,True,2026-11-27T14:00:00.000Z,2019-08-01T00:00:00.000Z,/Staff/IT',
  'shared.ops@example.org,False,,,True,False,False,False,1970-01-01T00:00:00.000Z,2018-01-01T00:00:00.000Z,/Shared',
  'tech.east@example.org,False,,,False,True,True,True,2026-11-25T10:00:00.000Z,2021-01-01T00:00:00.000Z,/Schools/East',
  'dana.example@example.org,False,,,False,True,True,True,2026-11-26T10:00:00.000Z,2020-01-01T00:00:00.000Z,/Staff'
].join('\n');
export const MEMBER_USERS = [
  USERS_HEADER,
  'pat.example@example.org,False,,,False,False,True,False,2026-11-20T00:00:00.000Z,2017-01-01T00:00:00.000Z,/Staff',
  'lee.sample@example.org,True,ADMIN,2026-06-01T00:00:00.000Z,False,False,True,False,2026-05-01T00:00:00.000Z,2016-01-01T00:00:00.000Z,/Staff'
].join('\n');
