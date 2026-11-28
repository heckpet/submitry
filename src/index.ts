// Placeholder so the deploy button can read this project. The build replaces it with the licensed release;
// if the license check fails, the build stops and this file is never deployed.
export default {
  fetch: () => new Response('Submitry is not installed yet: the licensed build has not run.\n', { status: 503 }),
}
