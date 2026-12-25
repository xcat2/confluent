# vim: tabstop=4 shiftwidth=4 softtabstop=4

# Copyright 2026 MEGWARE Computer Vertrieb und Service GmbH
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Deployment features: profile shaped directories layered on an OS profile,
# selected by 'features:' in profile.yaml and deployment.features. This
# module resolves them for everything that uses them.

import os
import re
import yaml

import confluent.exceptions as exc
import confluent.util as util

PUBLICDIR = '/var/lib/confluent/public/features'
PRIVATEDIR = '/var/lib/confluent/private/features'
PROFILEDIR = '/var/lib/confluent/public/os'
STOCKDIR = '/opt/confluent/lib/osdeploy/features'

NAME_RE = re.compile(r'^[a-z0-9][a-z0-9._-]*\Z')
VALUE_RE = re.compile(r'^[A-Za-z0-9._:/+@-]*\Z')
# Characters GRUB treats specially, not allowed in kernel arguments
GRUB_UNSAFE = set('&;|<>$\'"`\\{}')
PHASES = ('pre.d', 'post.d', 'firstboot.d', 'onboot.d')
ANSIBLE_PHASES = ('post.d', 'firstboot.d', 'onboot.d')
METAKEYS = ('label', 'description', 'compatible', 'default', 'choices',
            'kernelargs', 'installedargs')

# Parsed YAML by filename, reread when its mtime changes
_yamlcache = {}


class FeatureError(Exception):
    pass


def valid_name(name):
    return bool(name and NAME_RE.match(name) and '..' not in name)


def parse_entries(text, errors):
    """Parse a feature list string ('a,b=1,c=') into entries

    Returns a list of (name, value) tuples, value is None for a bare name.
    Invalid entries are left out and described in errors.
    """
    entries = []
    if text is None:
        return entries
    if isinstance(text, (list, tuple)):
        items = text
    else:
        items = str(text).split(',')
    for item in items:
        if item is None:
            continue
        item = str(item).strip()
        if not item:
            continue
        if '=' in item:
            name, value = item.split('=', 1)
            name = name.strip()
            value = value.strip()
        else:
            name, value = item, None
        if not valid_name(name):
            errors.append('invalid feature name "{0}"'.format(name))
        elif value is not None and not VALUE_RE.match(value):
            errors.append('invalid value "{0}" for feature "{1}"'.format(
                value, name))
        else:
            entries.append((name, value))
    return entries


def _cached_yaml(filename, check=None):
    """Parsed content of filename, passed through check if given"""
    try:
        mtime = os.stat(filename).st_mtime_ns
    except FileNotFoundError:
        mtime = None
    except OSError as e:
        return FeatureError('Unable to stat {0}: {1}'.format(filename, e))
    ent = _yamlcache.get(filename)
    if ent and ent[0] == mtime:
        return ent[1]
    data = None
    if mtime is not None:
        try:
            with open(filename, 'r') as yin:
                data = yaml.safe_load(yin)
        except (yaml.YAMLError, ValueError) as e:
            data = FeatureError('Unable to parse {0}: {1}'.format(filename, e))
        except FileNotFoundError:
            pass
        except OSError as e:
            # not cached, as fixing permissions does not change the mtime
            return FeatureError('Unable to read {0}: {1}'.format(filename, e))
    if check is not None and not isinstance(data, FeatureError):
        try:
            data = check(data)
        except FeatureError as e:
            data = e
    _yamlcache[filename] = (mtime, data)
    return data


def _check_argspec(name, key, spec, choices):
    if spec is None:
        return
    if isinstance(spec, str):
        specs = [spec]
    elif isinstance(spec, dict):
        for k in spec:
            if not isinstance(k, str):
                raise FeatureError(
                    'Feature "{0}": keys of {1} must be strings, quote {2!r} in feature.yaml'.format(name, key, k))
            if not isinstance(spec[k], str):
                raise FeatureError(
                    'Feature "{0}": values of {1} must be strings'.format(name, key))
            if choices is not None and k not in choices:
                raise FeatureError(
                    'Feature "{0}": "{1}" in {2} is not one of the choices'.format(name, k, key))
        specs = list(spec.values())
    else:
        raise FeatureError(
            'Feature "{0}": {1} must be a string or a mapping of value to string'.format(name, key))
    for arg in specs:
        bad = GRUB_UNSAFE.intersection(arg)
        if bad:
            raise FeatureError(
                'Feature "{0}": {1} contains unsupported characters {2}'.format(
                    name, key, ''.join(sorted(bad))))


def _validate_meta(name, meta):
    if meta is None:
        meta = {}
    if not isinstance(meta, dict):
        raise FeatureError('Feature "{0}": feature.yaml must be a mapping'.format(name))
    for key in meta:
        if not isinstance(key, str):
            raise FeatureError('Feature "{0}": feature.yaml keys must be strings'.format(name))
    for key in ('label', 'description', 'default'):
        if key in meta and meta[key] is not None and not isinstance(meta[key], str):
            raise FeatureError(
                'Feature "{0}": {1} must be a string, quote it in feature.yaml'.format(name, key))
    default = meta.get('default')
    if default is not None and not VALUE_RE.match(default):
        raise FeatureError('Feature "{0}": invalid default "{1}"'.format(name, default))
    choices = meta.get('choices')
    if choices is not None:
        if not isinstance(choices, list):
            raise FeatureError('Feature "{0}": choices must be a list'.format(name))
        for choice in choices:
            if not isinstance(choice, str):
                raise FeatureError(
                    'Feature "{0}": choice {1!r} must be a string, quote it in feature.yaml'.format(name, choice))
            if not VALUE_RE.match(choice):
                raise FeatureError('Feature "{0}": invalid choice "{1}"'.format(name, choice))
        if default is not None and default not in choices:
            raise FeatureError(
                'Feature "{0}": default "{1}" is not one of the choices'.format(name, default))
    compatible = meta.get('compatible')
    if compatible is not None:
        if isinstance(compatible, str):
            compatible = [compatible]
        if not isinstance(compatible, list) or not all(isinstance(x, str) for x in compatible):
            raise FeatureError('Feature "{0}": compatible must be a list of strings'.format(name))
        meta['compatible'] = compatible
    _check_argspec(name, 'kernelargs', meta.get('kernelargs'), choices)
    _check_argspec(name, 'installedargs', meta.get('installedargs'), choices)
    return meta


def load_feature(name):
    """Return the validated feature.yaml content of a feature

    Returns None if the feature does not exist, {} if it exists without
    feature.yaml. Raises FeatureError if feature.yaml is invalid. The result
    is cached until feature.yaml changes.
    """
    if not valid_name(name):
        raise FeatureError('Invalid feature name "{0}"'.format(name))
    pubdir = os.path.join(PUBLICDIR, name)
    if not os.path.isdir(pubdir):
        return {} if os.path.isdir(os.path.join(PRIVATEDIR, name)) else None
    meta = _cached_yaml(os.path.join(pubdir, 'feature.yaml'),
                        lambda data: _validate_meta(name, data))
    if isinstance(meta, FeatureError):
        raise FeatureError(str(meta))
    return dict(meta)


def list_features():
    names = set()
    for base in (PUBLICDIR, PRIVATEDIR):
        try:
            for ent in os.listdir(base):
                if valid_name(ent) and os.path.isdir(os.path.join(base, ent)):
                    names.add(ent)
        except OSError:
            pass
    return list(util.natural_sort(names))


def _listdir(path, hidden=False):
    # hidden for profile directories, /self/scriptlist always listed those
    try:
        return list(util.natural_sort(
            x for x in os.listdir(path) if hidden or not x.startswith('.')))
    except (FileNotFoundError, NotADirectoryError):
        # a phase without scripts, any other error must not look like one
        return []


def feature_phases(name):
    """List the phases a feature provides, e.g. ['pre.d', 'ansible/post.d']"""
    phases = []
    # what script_plan and ansible_plan would run
    for phase in PHASES:
        dirname = os.path.join(PUBLICDIR, name, 'scripts', phase)
        if [x for x in _listdir(dirname)
                if not os.path.isdir(os.path.join(dirname, x))]:
            phases.append(phase)
    for phase in ANSIBLE_PHASES:
        for base in (PUBLICDIR, PRIVATEDIR):
            if _plays(_listdir(os.path.join(base, name, 'ansible', phase))):
                phases.append('ansible/' + phase)
                break
    try:
        with open(os.path.join(PRIVATEDIR, name, 'syncfiles')) as sin:
            # the template of osdeploy features create has only comments
            if any(x.split('#', 1)[0].strip() for x in sin):
                phases.append('syncfiles')
    except OSError:
        pass
    return phases


def feature_info(name):
    meta = load_feature(name)
    if meta is None:
        raise FeatureError('Feature "{0}" does not exist'.format(name))
    info = dict(meta)
    info['name'] = name
    info['phases'] = feature_phases(name)
    pubdir = os.path.join(PUBLICDIR, name)
    if os.path.islink(pubdir):
        info['source'] = os.readlink(pubdir)
    return info


def _valid_profile(profile):
    return isinstance(profile, str) and bool(profile) and '/' not in profile and not profile.startswith('.')


def profile_exists(profile):
    if not _valid_profile(profile):
        return False
    return os.path.isdir(os.path.join(PROFILEDIR, profile))


def profile_features(profile, errors):
    """Entries baked into a profile with 'features:' in profile.yaml"""
    if not _valid_profile(profile):
        return []
    pinfo = _cached_yaml(os.path.join(PROFILEDIR, profile, 'profile.yaml'))
    if isinstance(pinfo, FeatureError):
        raise FeatureError(str(pinfo))
    if not isinstance(pinfo, dict):
        return []
    return parse_entries(pinfo.get('features', None), errors)


def profile_category(profile):
    """Return the oscategory of a profile, or None if it cannot be determined

    The category comes from the distdir recorded in manifest.yaml, which also
    tells install and diskless profiles apart (el9 vs el9-diskless), without
    resolving symlinks (el9 links to el8). The distribution's distinfo.yaml
    is the fallback.
    """
    if not _valid_profile(profile):
        return None
    profdir = os.path.join(PROFILEDIR, profile)
    manifest = _cached_yaml(os.path.join(profdir, 'manifest.yaml'))
    if isinstance(manifest, dict):
        distdir = manifest.get('distdir', '')
        if isinstance(distdir, str):
            parts = distdir.rstrip('/').split('/')
            if 'osdeploy' in parts:
                idx = parts.index('osdeploy')
                if idx + 1 < len(parts):
                    return parts[idx + 1]
    distinfo = _cached_yaml(os.path.join(profdir, 'distribution', 'distinfo.yaml'))
    if isinstance(distinfo, dict) and isinstance(distinfo.get('category'), str):
        return distinfo['category']
    return None


def category_matches(token, category):
    if token == category:
        return True
    # 'el' matches el8 and el9 but not el9-diskless, 'el-diskless' does
    m = re.match(r'^([a-z_]+)(-.*)?\Z', token)
    if not m:
        return False
    family, suffix = m.group(1), m.group(2) or ''
    return bool(re.match(r'^{0}\d+(\.\d+)?{1}\Z'.format(
        re.escape(family), re.escape(suffix)), category))


def is_compatible(meta, category):
    """True, False, or None when the profile category is unknown"""
    compatible = (meta or {}).get('compatible')
    if not compatible:
        return True
    if category is None:
        return None
    for token in compatible:
        if category_matches(token, category):
            return True
    return False


class Resolution(object):
    """Effective features of a node for a profile

    active is the ordered list of (name, value) of the features that apply.
    errors are problems that must block deployment, warnings are
    informational (e.g. skipped incompatible features).
    """

    def __init__(self, profile):
        self.profile = profile
        self.category = profile_category(profile) if profile else None
        self.active = []
        self.metadata = {}
        self.errors = []
        self.warnings = []

    @property
    def valuemap(self):
        return dict(self.active)

    def to_dict(self):
        # The HTTP API sorts object keys. Keep precedence explicit in a list.
        return {'profile': self.profile, 'oscategory': self.category,
                'features': [{'name': name, 'value': value}
                             for name, value in self.active],
                'errors': self.errors, 'warnings': self.warnings}

    def args(self, key):
        """kernelargs or installedargs contributed by active features"""
        args = []
        for name, value in self.active:
            spec = self.metadata[name].get(key)
            if isinstance(spec, dict):
                # the value is only ever a lookup key, never interpolated
                spec = spec.get(value or '')
            if spec:
                args.append(' '.join(str(spec).split()))
        return ' '.join(args)


def _resolve_entries(res, entries, validating_write=False):
    """Fill res from an ordered list of (name, value, baked)

    A repeated name keeps its first position and takes the later value, a
    later bare name (value None) keeps an earlier value. A bare name alone
    gets the default, '=' is an explicit empty value.
    """
    order = []
    byname = {}
    for name, value, baked in entries:
        if name not in byname:
            order.append(name)
        prev, prevbaked = byname.get(name, (None, False))
        byname[name] = (prev if value is None else value, baked or prevbaked)
    for name in order:
        explicit, baked = byname[name]
        try:
            meta = load_feature(name)
        except FeatureError as e:
            res.errors.append(str(e))
            continue
        if meta is None:
            res.errors.append('feature "{0}" does not exist'.format(name))
            continue
        unknown = sorted(set(meta).difference(METAKEYS))
        if unknown:
            res.warnings.append('feature "{0}" has unknown keys in feature.yaml: {1}'.format(
                name, ', '.join(unknown)))
        # A profile can supply the value for a bare name. An explicit
        # empty value still has to satisfy choices at write time.
        if validating_write and explicit is None and meta.get('default') is None:
            continue
        value = (meta.get('default') or '') if explicit is None else explicit
        choices = meta.get('choices')
        if choices is not None and value not in choices:
            res.errors.append('feature "{0}": "{1}" is not one of {2}'.format(
                name, value, ', '.join(choices)))
            continue
        compat = is_compatible(meta, res.category)
        if compat is False:
            message = 'compatible with {0}; profile {1} is {2}'.format(
                ', '.join(meta['compatible']), res.profile, res.category)
            if baked:
                res.errors.append('profile-baked feature "{0}" is {1}'.format(
                    name, message))
            else:
                res.warnings.append('skipping feature "{0}" ({1})'.format(
                    name, message))
            continue
        if compat is None:
            res.warnings.append(
                'compatibility of feature "{0}" with profile {1} is unknown'.format(name, res.profile))
        res.active.append((name, value))
        res.metadata[name] = meta


def resolve(cfg, node, profile=None, attribs=None):
    """Resolve the effective features of node

    profile defaults to the node's pending, then staged, then active profile.
    attribs may pass already fetched deployment.* attributes of the node.
    Genesis profiles ignore features.
    """
    if attribs is None:
        attribs = cfg.get_node_attributes(
            node, ('deployment.*',)).get(node, {})
    for attr in ('deployment.pendingprofile', 'deployment.stagedprofile',
                 'deployment.profile'):
        profile = profile or attribs.get(attr, {}).get('value') or ''
    res = Resolution(profile)
    if profile.startswith('genesis-'):
        return res
    entries = []
    errors = []
    try:
        for name, value in profile_features(profile, errors):
            entries.append((name, value, True))
    except FeatureError as e:
        errors.append(str(e))
    res.errors.extend('profile {0}: {1}'.format(profile, x) for x in errors)
    attrib = attribs.get('deployment.features', {})
    if attrib.get('broken'):
        res.errors.append('deployment.features expression is broken: {0}'.format(
            attrib['broken']))
    else:
        errors = []
        for name, value in parse_entries(attrib.get('value', None), errors):
            entries.append((name, value, False))
        res.errors.extend('deployment.features: {0}'.format(x) for x in errors)
    _resolve_entries(res, entries)
    return res


def _supports_installedargs(profdir, functions):
    # EL reads installedargs directly from deploycfg. Other installers
    # call a helper. A customized installer may predate the helper even
    # after scripts/functions has been rebased.
    helper = b'confluent_installedargs' in functions
    reads_profile = False
    for script in ('pre.sh', 'post.sh'):
        try:
            with open(os.path.join(profdir, 'scripts', script), 'rb') as src:
                for line in src:
                    if b'installedargs' not in line or line.lstrip().startswith(b'#'):
                        continue
                    if b'confluent_installedargs' in line:
                        return helper
                    if b'confluent.deploycfg' in line:
                        return True
                    reads_profile = True
        except FileNotFoundError:
            continue
        except OSError:
            return False
    # For installers outside these scripts, the helper indicates the
    # profile generation that first supported per-node installedargs.
    return helper and not reads_profile


def rebase_warning(res):
    """Warn about missing profile support for active deployment features."""
    if not res.active or not _valid_profile(res.profile):
        return None
    profdir = os.path.join(PROFILEDIR, res.profile)
    try:
        with open(os.path.join(profdir, 'scripts', 'functions'), 'rb') as funcs:
            functions = funcs.read()
    except OSError:
        functions = b''
    warnings = []
    if res.args('installedargs').strip() and not _supports_installedargs(profdir, functions):
        warnings.append('profile {0} may ignore feature installedargs. Check that the installer '
                        'reads installedargs from confluent.deploycfg.'.format(res.profile))
    if b'/self/scripts/' not in functions:
        names = [name for name, _ in res.active
                 if set(PHASES).intersection(feature_phases(name))]
        if names:
            warnings.append('profile {0} may skip feature scripts ({1}), check scripts/functions '
                            'or run "osdeploy rebase {0}"'.format(res.profile, ', '.join(names)))
    elif (res.category and category_matches('el', res.category) and
          any(path.startswith('features/') for path in script_plan(res, 'pre.d')) and
          not _has_kickstart_include(profdir)):
        warnings.append('profile {0} may ignore Kickstart directives from pre.d scripts. '
                        'Check for "%include /tmp/kickstart.features" in kickstart and '
                        '"touch /tmp/kickstart.features" in %pre.'.format(res.profile))
    return ' '.join(warnings) or None


def _has_kickstart_include(profdir):
    try:
        with open(os.path.join(profdir, 'kickstart'), 'rb') as ks:
            return any(line.split()[:2] == [b'%include', b'/tmp/kickstart.features']
                       for line in ks)
    except OSError:
        return False


def check_entries(text):
    """Check a deployment.features value independent of any profile

    Returns a list of problems (missing features, invalid values). Used to
    validate attribute writes.
    """
    res = Resolution('')
    _resolve_entries(res, [(n, v, False) for n, v in parse_entries(text, res.errors)],
                     validating_write=True)
    return res.errors


def check_attribute(attribs):
    # A literal deployment.features written to a node or group is checked
    # like validvalues, an expression ({'expression': ...} by now) resolves
    # per node and is checked at deployment
    value = attribs.get('deployment.features', None)
    if isinstance(value, dict):
        value = value.get('value', None)
    if not isinstance(value, str) or not value:
        return
    problems = check_entries(value)
    if problems:
        raise exc.InvalidArgumentException(
            'deployment.features: ' + '; '.join(problems))


def has_kernelargs(cfg, node, profile, attribs=None):
    """Fast check whether features contribute boot kernel arguments

    Used per DHCP request, relies on the metadata cache.
    """
    try:
        if attribs is not None and not attribs.get(
                'deployment.features', {}).get('value', None) and not profile_features(profile, []):
            return False
        res = resolve(cfg, node, profile, attribs)
    except Exception:
        return False
    return bool(res.args('kernelargs'))


def check_phase(phase):
    """Reject a phase that is not a directory below scripts/ or ansible/

    Same rule as get_scriptlist in selfservice: no '..' and not the base
    itself. Nested phases such as 'sub/dir' are allowed.
    """
    if not phase or '..' in phase or os.path.normpath('/base/' + phase) == '/base':
        raise FeatureError('Invalid phase "{0}"'.format(phase))


def phase_dir(base, phase):
    """Directory of a checked phase below base

    The phase as requested if it is a directory, else with '.d' appended if
    that is one, the lookup the deployment scripts have always relied on.
    """
    target = os.path.abspath(base + '/' + phase)
    if not os.path.isdir(target) and os.path.isdir(target + '.d'):
        target += '.d'
    return target


def _merge_plan(sources, replaced=None):
    """Merge (dirname, files) sources into a list of paths

    A later source replaces a file of the same name, the result is in natural
    sort order by name. replaced collects (old path, new path) if given.
    """
    chosen = {}
    for dirname, files in sources:
        for fname in files:
            path = os.path.join(dirname, fname)
            if replaced is not None and fname in chosen:
                replaced.append((chosen[fname], path))
            chosen[fname] = path
    return [chosen[x] for x in util.natural_sort(chosen)]


def script_plan(res, phase, replaced=None):
    """Merged scripts of a phase for a resolution

    Returns paths relative to /confluent-public/, always <root>/<directory of
    the phase>/<name> with root os/<profile>/scripts or
    features/<feature>/scripts. The directory of the phase may have several
    components.
    """
    check_phase(phase)
    sources = []
    if res.profile:
        base = os.path.join(PROFILEDIR, res.profile, 'scripts')
        dirname = phase_dir(base, phase)
        sources.append(('os/{0}/scripts/{1}'.format(
            res.profile, os.path.relpath(dirname, os.path.abspath(base))),
            _listdir(dirname, hidden=True)))
    for name, _ in res.active:
        base = os.path.join(PUBLICDIR, name, 'scripts')
        dirname = phase_dir(base, phase)
        files = [x for x in _listdir(dirname)
                 if not os.path.isdir(os.path.join(dirname, x))]
        sources.append(('features/{0}/scripts/{1}'.format(
            name, os.path.relpath(dirname, os.path.abspath(base))), files))
    return _merge_plan(sources, replaced)


def _plays(files):
    return [x for x in files if x.endswith('.yml') or x.endswith('.yaml')]


def ansible_plan(res, phase, replaced=None):
    """Merged ansible plays of a phase, a list of absolute paths

    Unless active features have plays for the phase, this preserves the
    legacy order of all public plays, then all private plays of the profile.
    Otherwise private overrides public within a source, later sources
    override earlier ones, and the winners are natural sorted by filename.
    """
    check_phase(phase)
    sources = []
    if res.profile:
        for privacy in ('public', 'private'):
            dirname = phase_dir('/var/lib/confluent/{0}/os/{1}/ansible'.format(
                privacy, res.profile), phase)
            sources.append((dirname, _plays(_listdir(dirname, hidden=True))))
    featsources = []
    for name, _ in res.active:
        for base in (PUBLICDIR, PRIVATEDIR):
            dirname = phase_dir(os.path.join(base, name, 'ansible'), phase)
            files = _plays(_listdir(dirname))
            if files:
                featsources.append((dirname, files))
    if not featsources:
        return [os.path.join(dirname, x) for dirname, files in sources
                for x in files]
    return _merge_plan(sources + featsources, replaced)


def replaced_warning(res):
    """Warn about scripts and plays that do not run, as a later source has
    one of the same name."""
    replaced = []
    for phase in PHASES:
        script_plan(res, phase, replaced)
    for phase in ANSIBLE_PHASES:
        ansible_plan(res, phase, replaced)
    return '; '.join('{1} replaces {0}'.format(*x) for x in replaced) or None
