import { MODELS } from '../config/index.mjs';
import { newApiKey } from '../lib/auth.mjs';
import { badRequest, json, notFound, optionalText, requireText } from '../lib/http.mjs';

function publicProject(project) {
  return {
    id: project.id,
    name: project.name,
    description: project.description,
    systemPrompt: project.systemPrompt,
    defaultModel: project.defaultModel,
    createdAt: project.createdAt,
    updatedAt: project.updatedAt,
  };
}

function publicKey(key) {
  return {
    id: key.id,
    name: key.name,
    prefix: key.prefix,
    projectId: key.projectId,
    createdAt: key.createdAt,
    lastUsedAt: key.lastUsedAt,
    revokedAt: key.revokedAt,
  };
}

function projectFields(body, { partial }) {
  const fields = {};
  if (!partial || body.name !== undefined) fields.name = requireText(body.name, 'name', 80);
  if (!partial || body.description !== undefined) {
    fields.description = optionalText(body.description, 'description', 500);
  }
  if (!partial || body.systemPrompt !== undefined) {
    fields.systemPrompt = optionalText(body.systemPrompt, 'systemPrompt', 8_000);
  }
  if (!partial || body.defaultModel !== undefined) {
    const model = body.defaultModel ?? null;
    if (model !== null && !Object.hasOwn(MODELS, model)) throw badRequest('defaultModel is not a known model');
    fields.defaultModel = model;
  }
  return fields;
}

export function register(router, { auth, store, clock, ids }) {
  router.get('/v1/orgs/:orgId/projects', auth.session, auth.member(), (req) => {
    const projects = store.projects.filter((p) => p.orgId === req.org.id).map(publicProject);
    return json(200, { projects });
  });

  router.post('/v1/orgs/:orgId/projects', auth.session, auth.member('admin'), (req) => {
    const now = clock.now();
    const project = store.projects.insert({
      id: ids.next('prj'),
      orgId: req.org.id,
      ...projectFields(req.json(), { partial: false }),
      createdBy: req.user.id,
      createdAt: now,
      updatedAt: now,
    });
    return json(201, { project: publicProject(project) });
  });

  router.get('/v1/orgs/:orgId/projects/:projectId', auth.session, auth.member(), (req) => {
    const project = store.projects.get(req.params.projectId);
    if (!project) throw notFound('project not found');
    return json(200, { project: publicProject(project) });
  });

  router.patch('/v1/orgs/:orgId/projects/:projectId', auth.session, auth.member('admin'), (req) => {
    const project = store.projects.get(req.params.projectId);
    if (!project || project.orgId !== req.org.id) throw notFound('project not found');
    Object.assign(project, projectFields(req.json(), { partial: true }), { updatedAt: clock.now() });
    return json(200, { project: publicProject(project) });
  });

  router.get('/v1/orgs/:orgId/keys', auth.session, auth.member('admin'), (req) => {
    const keys = store.apiKeys.filter((k) => k.orgId === req.org.id).map(publicKey);
    return json(200, { keys });
  });

  router.post('/v1/orgs/:orgId/keys', auth.session, auth.member('admin'), (req) => {
    const body = req.json();
    const name = requireText(body.name, 'name', 80);
    let projectId = null;
    if (body.projectId !== undefined && body.projectId !== null) {
      const project = store.projects.get(String(body.projectId));
      if (!project || project.orgId !== req.org.id) throw notFound('project not found');
      projectId = project.id;
    }
    const { secret, prefix, hash } = newApiKey();
    const key = store.apiKeys.insert({
      id: ids.next('key'),
      orgId: req.org.id,
      projectId,
      name,
      prefix,
      hash,
      createdBy: req.user.id,
      createdAt: clock.now(),
      lastUsedAt: null,
      revokedAt: null,
    });
    return json(201, { key: publicKey(key), secret });
  });

  router.delete('/v1/orgs/:orgId/keys/:keyId', auth.session, auth.member('admin'), (req) => {
    const key = store.apiKeys.find((k) => k.id === req.params.keyId && k.orgId === req.org.id);
    if (!key) throw notFound('key not found');
    key.revokedAt ??= clock.now();
    return json(200, { key: publicKey(key) });
  });
}
