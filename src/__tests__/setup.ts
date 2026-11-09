import { beforeEach } from 'vitest';
import { resetSessions } from '../client.js';

// Never let a developer's real credentials or mode leak into the suite.
for (const key of ['COVE_PARTNER', 'COVE_USERNAME', 'COVE_API_TOKEN', 'AUTH_MODE', 'COVE_TOOL_TIERS', 'CONDUIT_S2S_SECRET']) delete process.env[key];

// Every test starts with an empty visa cache.
beforeEach(() => resetSessions());
