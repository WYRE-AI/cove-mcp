/**
 * The 29 Cove JSON-RPC read methods this server exposes, one tool each, plus
 * the M365 protected-users tool (src/tools/m365.ts), all read tier. Method and parameter names are case-sensitive and follow the
 * official schema (Schema_23.3.json) and the developer.n-able.com guides;
 * review changes against them line by line. Login is not a tool: the client
 * calls it to obtain the visa.
 */
import { ArgumentError } from '../types.js';
import { methodTool, type Method, type Param } from './endpoint.js';
import { m365ProtectedUsersTool } from './m365.js';
import type { ToolArgs, ToolDef } from './types.js';

// ---- shared parameters ----------------------------------------------------

const id = (wire: string, what: string, required = true): Param => ({ type: 'id', wire, required, description: `${what} (integer ID).` });

const OWN_CUSTOMER =
  "Optional: when omitted, the API user's own customer is used (the PartnerId from cove_auth_context_get). Pass a child customer's ID from cove_partners_list to look below it; do not guess IDs or names";

const partnerId = (wire = 'partnerId'): Param => ({
  type: 'id',
  wire,
  required: false,
  defaultsToBoundPartner: true,
  description: `Customer (partner) ID (integer). ${OWN_CUSTOMER}.`,
});

/** PartnerFields values documented on the EnumeratePartners guide. */
const PARTNER_FIELDS = [0, 1, 3, 4, 5, 8, 9, 10, 18, 20] as const;

const fields = (wire = 'fields'): Param => ({
  type: 'int_enum_array',
  wire,
  enum: PARTNER_FIELDS,
  description:
    'Which customer fields to return: 0 Name, 1 Level, 3 ChildServiceTypes, 4 ServiceType, 5 State, 8 LocationId, 9 Flags, 10 Company info, 18 ExternalCode and MailFrom, 20 CreationTime.',
});

const PARTNER_STATES = ['Registered', 'InProduction', 'Rejected', 'InTrial', 'NotActive', 'WaitingForProduction', 'Expired'] as const;
const PARTNER_LEVELS = ['Root', 'SubRoot', 'Distributor', 'SubDistributor', 'Reseller', 'EndCustomer', 'Site'] as const;
const PARTNER_SORT = ['ById', 'ByName', 'ByLevelAndName', 'ByCreationTime'] as const;

/** PartnerTreeFilter (EnumerateChildPartners guide). */
function partnerFilter(): Record<string, Param> {
  return {
    states: { type: 'string_array', wire: 'partnerFilter.States', enum: PARTNER_STATES, description: 'Only customers in these states.' },
    name_pattern: { type: 'string', wire: 'partnerFilter.NamePattern', description: 'Only customers whose name matches this text.' },
    levels: { type: 'string_array', wire: 'partnerFilter.Levels', enum: PARTNER_LEVELS, description: 'Only customers at these levels.' },
    sort_order: { type: 'string', wire: 'partnerFilter.SortOrder', enum: PARTNER_SORT, description: 'Sort order of the returned customers.' },
    external_code_pattern: {
      type: 'string',
      wire: 'partnerFilter.ExternalCodePattern',
      description: 'Only customers whose external code (e.g. a PSA or RMM ID) matches this text.',
    },
  };
}

/**
 * Column I3 (legacy QW) is the device's plaintext password. It is refused in
 * Columns, Totals, Filter and OrderBy (a filter on it would be a password
 * oracle) under any zero padding (I03), and any I3/QW value that still comes
 * back is redacted. The ANY pseudo-column matches across columns and it is
 * not documented whether that includes I3, so it is refused as well.
 */
const SECRET_COLUMN = /(^|[^A-Za-z0-9])(I0*3|QW)(?![A-Za-z0-9])/i;
const ANY_COLUMN = /(^|[^A-Za-z0-9])ANY(?![A-Za-z0-9])/i;

function refuseSecretColumns(args: ToolArgs): void {
  for (const key of ['columns', 'totals', 'filter', 'order_by']) {
    const value = args[key];
    const items = (Array.isArray(value) ? value : [value]).filter((v): v is string => typeof v === 'string');
    if (items.some((v) => SECRET_COLUMN.test(v))) {
      throw new ArgumentError(`"${key}" refers to column I3/QW (device password), which this server never reads.`);
    }
    if (items.some((v) => ANY_COLUMN.test(v))) {
      throw new ArgumentError(`"${key}" uses the ANY pseudo-column, which may include the device password column; name a specific column such as I1.`);
    }
  }
}

// ---- tools ------------------------------------------------------------------

const AUDIT_ENTITIES = [
  'Account', 'AccountCustomColumnValues', 'AccountExpirationTimeToUnlimited', 'AccountFeatures', 'AccountGroup', 'AccountGroups',
  'AccountHistoryStatistics', 'AccountInfo', 'AccountInfoById', 'AccountLabel', 'AccountNode', 'AccountNodeInfo', 'AccountPassword',
  'AccountStatistics', 'AccountStatisticsReports', 'Accounts', 'ActiveNotificationRules', 'AdvancedPartnerProperties',
  'AdvancedPartnerPropertiesInfo', 'AdvancedPartnerPropertiesInfos', 'AggregatedStatisticsHistory', 'AirBackupLicense', 'AllNotificationRules',
  'AllActiveNotificationRules', 'AllInactiveNotificationRules', 'AllContactPersons', 'AllNotificationTransports', 'AllowedUpdatePackageVersions',
  'AllPayeeBills', 'AuditActions', 'AuditActionEntityTypes', 'AuditActionOperationTypes', 'AuditActionResultTypes', 'AutoLoginUrl',
  'BillingContactPersons', 'BrandingPath', 'CloudInfo', 'Columns', 'CommonStatistics', 'ContactNote', 'ContactNoteInfo', 'ContactNotes',
  'ContactPerson', 'ContactPersonInfo', 'ContactPersons', 'CustomColumn', 'CustomColumnInfo', 'CustomColumns', 'DoubleCheck',
  'DoubleCheckedLoginStatus', 'DownloadLinkVerb', 'EndCustomerPrice', 'EndCustomerPrices', 'ExternalPartnerProperties', 'Features',
  'FeaturesRestrictions', 'Invoices', 'Job', 'JobExecution', 'JobExecutionProgress', 'JobForExecution', 'Jobs', 'LastContactNotes', 'Location',
  'LocationDistance', 'LocationInfo', 'Locations', 'NotificationRule', 'NotificationRules', 'NotificationTemplate', 'NotificationTransport',
  'NotificationTransports', 'Partner', 'PartnerBranding', 'PartnerFeatures', 'PartnerInfo', 'PartnerOption', 'PartnerPriceCurrency',
  'PartnerPrivateFlags', 'PartnersRuleInactiveFor', 'PartnerState', 'PartnerStateTransitions', 'PartnerStates', 'PartnerUrl', 'PartnerUrls',
  'Partners', 'PartnersAtTime', 'PartnerRangeAggregatedStatisticsHistory', 'PartnersRuleAppliedTo', 'PartnerStatisticsReport', 'PayerBills',
  'Permissions', 'Product', 'ProductInfo', 'ProductionDates', 'Products', 'Query', 'RecentAggregatedStatisticsHistory', 'Region', 'Regions',
  'RemoteClientConnectionLocator', 'RemoteConnectionConfig', 'RemoteInstallationLocations', 'RemoteInstallationResult',
  'RemoteInstallationScanResult', 'RemovedPartner', 'Reports', 'ReserveNodeToHomeNode', 'RootJob', 'RootPartnerName', 'ServerInfo',
  'SimsPluginEnabled', 'SimsPluginEnabledForAnyChild', 'StatisticsHistoryAggregate', 'StatisticsHistoryAggregateDescriptors', 'Storage',
  'StorageInfo', 'StorageNode', 'StorageNodeEnvironment', 'StorageNodeExecutor', 'StorageNodeInfo', 'StorageNodeMode', 'StorageNodeState',
  'StorageNodes', 'StorageNodesByAccountId', 'StorageNodeUpdateEndpoint', 'StorageStatistics', 'Storages', 'Templates', 'Transport',
  'TrialActivityIndicators', 'UniquePartnerStates', 'UpdatePackagesPath', 'User', 'UserInfo', 'UserRoles', 'Users',
  'TeamViewerAccountIntegrationInfo', 'TeamViewerUserAuthInfo', 'TeamViewerCompanyIntegrationInfo', 'PartnerWebBranding', 'IndicativeInfo',
  'DetailedPartnerInfo', 'PartnerDetalizationData', 'UserSettings', 'AmazonSesEmail', 'PartnerUsersLoginTimes', 'GetPartnerInfoHistory',
  'PartnerProperty', 'IsDirectDebtor', 'AutoDeploymentPartnerSettings', 'AccountProfile', 'ReinstallationPassphrase', 'PartnerUid',
  'IsDoubleCheckAvailable', 'ViewDelivery', 'RestrainedUserInfo', 'RestrainedPartnerInfo', 'PersonalData', 'UnsubscribedNotification',
  'Passport', 'UserInvitation', 'Country', 'EncryptionKey', 'StorageNodeReservedStorage', 'SetAccountOverrideVirtual', 'AccountData', 'EulaInfo',
] as const;

const AUDIT_OPERATIONS = [
  'Add', 'Change', 'Check', 'Control', 'Delete', 'Disable', 'Enable', 'Enumerate', 'EnumerateByPartnerIds', 'EnumerateByPeriod',
  'EnumerateByAccountId', 'EnumerateByFilter', 'Execute', 'FindByName', 'Finish', 'Get', 'GetByGuid', 'GetByCompanyId', 'GetById',
  'GetByUserId', 'GetByName', 'GetByPartnerId', 'GetByToken', 'Is', 'Lookup', 'Modify', 'ModifyById', 'Move', 'Process', 'Promote', 'Relocate',
  'Remove', 'RemoveById', 'Report', 'Reset', 'Resolve', 'Set', 'SetById', 'Take', 'Undelete', 'Update', 'UpdateById', 'RemoveByGuid',
  'Register', 'Unregister', 'PasswordReset', 'Create', 'ModifyBatch', 'AcceptEula', 'DeclineEula', 'PasswordChange', 'GetWithExtraInfo',
  'Unsubscribe', 'RemovePersonalData', 'RemoveEmailUnsubscription', 'SendUserInvitation', 'AddInvitationLink', 'Subscribe',
] as const;

const METHODS: Method[] = [
  // Session / whoami
  {
    name: 'cove_auth_context_get',
    method: 'GetAuthContextFromVisa',
    description:
      'Show the authenticated context of the configured Cove API user (GetAuthContextFromVisa): the PartnerId it is bound to and the partners it may see. Use it first to find the root customer ID for the other tools, and as a connection test.',
  },

  // Devices and backup health
  {
    name: 'cove_device_statistics_list',
    method: 'EnumerateAccountStatistics',
    description:
      'Core backup-health query (EnumerateAccountStatistics): list devices under a customer with the requested column codes, e.g. I1 device name, I18 computer name, I14 used storage (bytes), I78 active data sources, D09F00 last session status, D09F09 last successful session time (Unix seconds). Use for failed and stale backup reports. For Microsoft 365 tenants (filter I59==2) the columns TM, GM, JM, D5F20 are license/protected-user COUNTS only; the named users come from cove_m365_protected_users_list. Pages with start_record_number/records_count; this server never pages automatically. Column I3 (device password) is refused. Use cove_columns_list for the available codes.',
    params: {
      partner_id: partnerId('query.PartnerId'),
      columns: {
        type: 'string_array',
        wire: 'query.Columns',
        pattern: /^[A-Za-z0-9]{1,16}$/,
        description: 'Column codes to return, e.g. ["I1","I18","I14","I78","D09F00","D09F09"]. Data source codes are zero-padded (D01, not D1).',
      },
      filter: {
        type: 'string',
        wire: 'query.Filter',
        description: "Cove filter expression on named columns, e.g. \"I78 =~ '*D01*'\" or \"I1 =~ 'Device*'\". The ANY pseudo-column and column I3/QW are refused.",
      },
      excluded_partners: { type: 'id_array', wire: 'query.ExcludedPartners', description: 'Customer IDs to leave out.' },
      selection_mode: {
        type: 'string',
        wire: 'query.SelectionMode',
        enum: ['Merged', 'PerInstallation'],
        description: 'Merged (one row per device) or PerInstallation.',
      },
      labels: { type: 'id_array', wire: 'query.Labels', description: 'Only devices with these label IDs.' },
      start_record_number: {
        type: 'integer',
        wire: 'query.StartRecordNumber',
        minimum: 0,
        default: 0,
        description: 'Zero-based offset of the first device to return (default 0).',
      },
      records_count: {
        type: 'integer',
        wire: 'query.RecordsCount',
        minimum: 1,
        maximum: 1000,
        default: 100,
        description: 'Devices per page (1-1000, default 100; larger values are capped by this server, Cove documents no maximum or default).',
      },
      order_by: { type: 'string', wire: 'query.OrderBy', description: 'Sort expression, e.g. a column code.' },
      totals: {
        type: 'string_array',
        wire: 'query.Totals',
        description: 'Aggregates over the selection (SUM, COUNT, MAX, MIN of a column), returned as totalStatistics.',
      },
    },
  },
  {
    name: 'cove_devices_list',
    method: 'EnumerateAccounts',
    description:
      'List backup devices (accounts) directly under a customer (EnumerateAccounts). Device Password and installation Token fields are always redacted. No paging; for large fleets prefer cove_device_statistics_list.',
    params: { partner_id: partnerId() },
  },
  {
    name: 'cove_device_get',
    method: 'GetAccountInfoById',
    description:
      'Get one backup device by account ID (GetAccountInfoById), with its home storage node. Device Password, installation Token, and storage credentials are always redacted.',
    params: { device_id: id('accountId', 'Device (account) ID') },
  },
  {
    name: 'cove_profiles_list',
    method: 'EnumerateAccountProfiles',
    description: 'List the backup profiles available to a customer (EnumerateAccountProfiles).',
    params: { partner_id: partnerId() },
  },
  {
    name: 'cove_profile_get',
    method: 'GetAccountProfileInfo',
    description: "Get one backup profile's settings (GetAccountProfileInfo).",
    params: { profile_id: id('accountProfileId', 'Backup profile ID') },
  },

  // Customers (partners)
  {
    name: 'cove_partners_list',
    method: 'EnumeratePartners',
    description: 'List the customers under a parent customer (EnumeratePartners), one level or the whole tree.',
    params: {
      parent_partner_id: {
        type: 'id',
        wire: 'parentPartnerId',
        required: false,
        defaultsToBoundPartner: true,
        description: `Parent customer ID (integer). ${OWN_CUSTOMER}.`,
      },
      fetch_recursively: { type: 'boolean', wire: 'fetchRecursively', description: 'true = every descendant; false = direct children only.' },
      fields: fields(),
    },
  },
  {
    name: 'cove_partner_children_list',
    method: 'EnumerateChildPartners',
    description:
      'Count the child customers of a customer (EnumerateChildPartners), optionally filtered by state, level, name, or external code. This server does not send the paging range, and without it Cove may return only the node with ActualChildCount and Children null; that does not mean there are no children. To list the children use cove_partners_list or cove_partner_tree_get.',
    params: { partner_id: partnerId(), fields: fields(), ...partnerFilter() },
  },
  {
    name: 'cove_partner_get',
    method: 'GetPartnerInfoById',
    description: "Get one customer's details by ID (GetPartnerInfoById).",
    params: { partner_id: partnerId() },
  },
  {
    name: 'cove_partner_get_by_name',
    method: 'GetPartnerInfo',
    description: 'Look up a customer by its exact name (GetPartnerInfo). Prefer cove_partner_get when you have the ID.',
    params: { name: { type: 'string', wire: 'name', required: true, description: 'Exact customer name.' } },
  },
  {
    name: 'cove_partner_properties_list',
    method: 'EnumeratePartnerProperties',
    description: 'List customer property definitions (EnumeratePartnerProperties).',
  },
  {
    name: 'cove_partner_state_get',
    method: 'GetPartnerState',
    description: "Get a customer's state, e.g. InProduction or InTrial (GetPartnerState).",
    params: { partner_id: partnerId() },
  },
  {
    name: 'cove_partner_tree_get',
    method: 'GetPartnerTree',
    description: 'Get the customer hierarchy below a customer (GetPartnerTree).',
    params: {
      partner_id: partnerId(),
      fields: fields(),
      filter: { type: 'string', wire: 'filter', description: 'Filter text applied to the tree.' },
      children_limit: { type: 'integer', wire: 'childrenLimit', minimum: 0, maximum: 1000, description: 'Maximum children per node (0-1000; capped).' },
      ...partnerFilter(),
    },
  },
  {
    name: 'cove_partner_history_list',
    method: 'GetPartnerInfoHistory',
    description: "Get a customer's change history (GetPartnerInfoHistory).",
    params: { partner_id: partnerId(), fields: fields() },
  },
  {
    name: 'cove_partner_ancestors_list',
    method: 'EnumerateAncestorPartners',
    description: "List a customer's parent chain up to the root (EnumerateAncestorPartners).",
    params: { partner_id: partnerId() },
  },

  // Storage
  {
    name: 'cove_storages_list',
    method: 'EnumerateStorages',
    description: 'List the storages (cloud storage locations) for a customer (EnumerateStorages).',
    params: { partner_id: partnerId() },
  },
  {
    name: 'cove_storage_get',
    method: 'GetStorageInfo',
    description: "Get one storage's details (GetStorageInfo).",
    params: { storage_id: id('storageId', 'Storage ID') },
  },
  {
    name: 'cove_storage_statistics_list',
    method: 'EnumerateStorageStatistics',
    description:
      'Storage usage statistics for a customer, for capacity and growth reporting (EnumerateStorageStatistics). Sizes are megabytes (the *InMb fields, e.g. UsedStorageInMb), unlike statistics column I14, which is bytes.',
    params: { partner_id: partnerId() },
  },
  {
    name: 'cove_storage_nodes_list',
    method: 'EnumerateStorageNodes',
    description: 'List the storage nodes in a storage (EnumerateStorageNodes). Storage credentials are always redacted.',
    params: { storage_id: id('storageId', 'Storage ID') },
  },
  {
    name: 'cove_storage_node_get',
    method: 'GetStorageNodeInfo',
    description: "Get one storage node's details (GetStorageNodeInfo). Storage credentials are always redacted.",
    params: { storage_node_id: id('storageNodeId', 'Storage node ID') },
  },
  {
    name: 'cove_storage_nodes_by_device_list',
    method: 'EnumerateStorageNodesByAccountId',
    description: 'Find which storage nodes hold the given devices (EnumerateStorageNodesByAccountId).',
    params: { device_ids: { type: 'id_array', wire: 'accounts', required: true, description: 'Device (account) IDs, 1-100.' } },
  },
  {
    name: 'cove_locations_list',
    method: 'EnumerateLocations',
    description: 'List storage locations, for a data-residency view (EnumerateLocations).',
  },
  {
    name: 'cove_regions_list',
    method: 'EnumerateRegions',
    description: 'List regions (EnumerateRegions).',
  },

  // Users and audit
  {
    name: 'cove_users_list',
    method: 'EnumerateUsers',
    description:
      'List the Cove management-console users (logins for the Cove web console and API users) of the given customers, for access reviews (EnumerateUsers). These are NOT Microsoft 365 or backed-up mailbox users: for the people behind M365 license counts use cove_m365_protected_users_list. Password fields are always redacted.',
    params: {
      partner_ids: {
        type: 'id_array',
        wire: 'partnerIds',
        required: false,
        defaultsToBoundPartner: true,
        description: `Customer IDs, 1-100. ${OWN_CUSTOMER}.`,
      },
    },
  },
  {
    name: 'cove_user_roles_list',
    method: 'EnumerateUserRoles',
    description: 'List the system user roles, e.g. SuperUser, Administrator, Manager, Operator, Supporter (EnumerateUserRoles).',
    params: { partner_id: id('partnerId', 'Customer whose roles to list; the guide sends it, the schema does not declare it', false) },
  },
  {
    name: 'cove_audit_actions_list',
    method: 'EnumerateAuditActions',
    description:
      'Audit log of console and API actions between two Unix timestamps (EnumerateAuditActions), optionally filtered by customer, user, entity, operation, or result. count_limit bounds the result (default 100, capped at 1000). Needs an API user role with "View user actions logs" (Administrator or SuperUser); other roles get error 13501.',
    fixed: { actionInfo: {} },
    params: {
      from: { type: 'timestamp', wire: 'from', required: true, description: 'Start of the window, Unix seconds.' },
      to: { type: 'timestamp', wire: 'to', required: true, description: 'End of the window, Unix seconds.' },
      count_limit: { type: 'integer', wire: 'countLimit', minimum: 1, maximum: 1000, default: 100, description: 'Maximum actions to return (1-1000, default 100; capped).' },
      include_all_sub_partners: { type: 'boolean', wire: 'includeAllSubPartners', description: 'Include actions in every sub-customer.' },
      reverse_order: { type: 'boolean', wire: 'reverseOrder', description: 'true = newest first.' },
      partner_id: id('actionInfo.PartnerId', 'Only actions performed in this customer', false),
      entity_partner_id: id('actionInfo.EntityPartnerId', 'Only actions on entities owned by this customer', false),
      user_id: id('actionInfo.UserId', 'Only actions by this console user', false),
      entity: { type: 'string', wire: 'actionInfo.Entity', enum: AUDIT_ENTITIES, description: 'Only actions on this entity type.' },
      operation: { type: 'string', wire: 'actionInfo.Operation', enum: AUDIT_OPERATIONS, description: 'Only this operation.' },
      result: { type: 'string', wire: 'actionInfo.Result', enum: ['Succeeded', 'Restricted'], description: 'Only this result.' },
    },
  },

  // Reporting metadata
  {
    name: 'cove_columns_list',
    method: 'EnumerateColumns',
    description: 'List the statistics column codes available for a customer, to build cove_device_statistics_list queries (EnumerateColumns).',
    params: { partner_id: partnerId() },
  },
  {
    name: 'cove_custom_columns_list',
    method: 'EnumerateCustomColumns',
    description: 'List custom column definitions for a customer (EnumerateCustomColumns).',
    params: { partner_id: partnerId() },
  },
  {
    name: 'cove_products_list',
    method: 'EnumerateProducts',
    description: 'List the products and retention plans assigned to a customer (EnumerateProducts).',
    params: {
      partner_id: partnerId(),
      current_partner_only: { type: 'boolean', wire: 'currentPartnerOnly', description: 'true = only products defined on this customer, not inherited ones.' },
    },
  },
];

function build(spec: Method): ToolDef {
  const def = methodTool(spec);
  if (spec.method !== 'EnumerateAccountStatistics') return def;
  return {
    ...def,
    handler: (args, creds) => {
      refuseSecretColumns(args);
      return def.handler(args, creds);
    },
  };
}

export const CATALOG_TOOLS: readonly ToolDef[] = [...METHODS.map(build), m365ProtectedUsersTool];
