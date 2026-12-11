import { createAudienceMeasurement, AUDIENCE_LABELS } from './audience-client.js';
import { audienceConfig } from './audience-config.js';

const audience = createAudienceMeasurement({
  ...audienceConfig,
  suppressed: () => new URLSearchParams(location.search).getAll('metrics').includes('off'),
});
audience.attachControl(document.querySelector('#audience-control'), AUDIENCE_LABELS);
audience.pageview(location.pathname);
