"""
Which images the prune of `sre preload-images` removes (``SRE/image_prune.py``): the names of
the images in one form, the patterns of ``images_kept_by_prune``, and the selection.  No store
here: the images are given.
"""
from pathlib import Path
from typing import NamedTuple

import pytest

from SRE import image_prune
from SRE.command import preload_images
from SRE.engine.base import StoredImage
from SRE.engine.podman_engine import qualified_image
from SRE.image_prune import canonical_name, kept_by, select, valid_patterns

_REPO = Path(__file__).resolve().parents[1]
_LAB_TREE = _REPO / 'lab' / 'sre'

DIGEST = 'sha256:' + 'ab' * 32


class Image(NamedTuple):
    id: str
    names: tuple = ()
    in_use: bool = False
    digests: tuple = ()


class TestCanonicalName:
    @pytest.mark.parametrize('name, full', [
        ('debian', 'docker.io/library/debian:latest'),
        ('debian:12', 'docker.io/library/debian:12'),
        ('library/debian:12', 'docker.io/library/debian:12'),
        ('docker.io/debian:12', 'docker.io/library/debian:12'),
        ('docker.io/library/debian:12', 'docker.io/library/debian:12'),
        ('index.docker.io/library/debian:12', 'docker.io/library/debian:12'),
        ('sysreseval/base13:1.55', 'docker.io/sysreseval/base13:1.55'),
        ('docker.io/sysreseval/base13:1.55', 'docker.io/sysreseval/base13:1.55'),
        ('sysreseval/base13', 'docker.io/sysreseval/base13:latest'),
        ('quay.io/frrouting/frr:10.3', 'quay.io/frrouting/frr:10.3'),
        ('Registry.Example.org/Team/app:1', 'registry.example.org/Team/app:1'),
        ('registry.example.org:5000/app', 'registry.example.org:5000/app:latest'),
        ('registry.example.org:5000/team/app:2', 'registry.example.org:5000/team/app:2'),
        ('localhost/app:1', 'localhost/app:1'),
        ('localhost:5000/app', 'localhost:5000/app:latest'),
        ('team/sub/app:1', 'docker.io/team/sub/app:1'),
        (f'debian@{DIGEST}', f'docker.io/library/debian@{DIGEST}'),
        (f'debian:12@{DIGEST}', f'docker.io/library/debian@{DIGEST}'),
        (f'registry.example.org:5000/app:1@{DIGEST}', f'registry.example.org:5000/app@{DIGEST}'),
        ('  debian:12 ', 'docker.io/library/debian:12'),
        ('', ''),
    ])
    def test_one_form(self, name, full):
        assert canonical_name(name) == full
        assert canonical_name(full) == full

    def test_a_tag_is_part_of_the_name(self):
        assert canonical_name('sysreseval/base13:1.38') != canonical_name('sysreseval/base13:1.55')
        assert canonical_name('debian') != canonical_name('debian:12')

    def test_every_image_of_the_lab_tree_as_podman_stores_it(self):
        """A lab names an image as for Docker and the store of Podman holds it with its
        registry: both are one name."""
        images = set()
        for path in sorted(_LAB_TREE.rglob('*.py')):
            images |= preload_images._extract_images_from_file(path)
        assert len(images) > 10
        for image in images:
            assert canonical_name(image) == canonical_name(qualified_image(image)), image
            assert canonical_name(qualified_image(image)) == qualified_image(image), image


class TestPatterns:
    @pytest.mark.parametrize('pattern, names, kept', [
        ('prom/node-exporter', ['prom/node-exporter:latest'], True),
        ('prom/node-exporter', ['docker.io/prom/node-exporter:v1.8'], True),
        ('prom/node-exporter:v1.8', ['docker.io/prom/node-exporter:v1.8'], True),
        ('prom/node-exporter:v1.8', ['docker.io/prom/node-exporter:v1.9'], False),
        ('prom/*', ['prom/node-exporter:latest'], True),
        ('prom/*', ['docker.io/prom/prometheus:v3'], True),
        ('docker.io/prom/*', ['prom/prometheus:v3'], True),
        ('prom/*', ['sysreseval/prom:1'], False),
        ('debian', ['debian:12'], True),
        ('debian', ['docker.io/library/debian:12'], True),
        ('library/debian', ['debian:12'], True),
        ('debian:1?', ['debian:12'], True),
        ('debian:1?', ['debian:9'], False),
        ('debian', ['sysreseval/debian:1'], False),
        ('registry.example.org/*', ['registry.example.org/team/app:3'], True),
        ('registry.example.org/*', ['registry.example.org:5000/team/app:3'], False),
        ('registry.example.org*', ['registry.example.org:5000/team/app:3'], True),
        ('sysreseval/base13:1.[0-4]*', ['sysreseval/base13:1.38'], True),
        ('sysreseval/base13:1.[0-4]*', ['sysreseval/base13:1.55'], False),
        ('Debian', ['debian:12'], False),             # the case counts
        ('*', ['debian:12'], True),
        ('*', [], False),                             # an image without a name has none to match
        ('localhost/*', ['localhost/podman-pause:5.4.2-1'], True),
        (f'*@{DIGEST}', [f'docker.io/library/debian@{DIGEST}'], True),
    ])
    def test_a_pattern(self, pattern, names, kept):
        assert (kept_by([pattern], names) == pattern) is kept

    def test_the_first_pattern_that_matches_is_told(self):
        assert kept_by(['alpine', 'deb*', 'debian'], ['debian:12']) == 'deb*'
        assert kept_by([], ['debian:12']) is None
        assert kept_by(['alpine'], ['debian:12', 'docker.io/library/alpine:3']) == 'alpine'

    @pytest.mark.parametrize('value', [(), [], ('prom/*',), ['a', 'b/*'], (' a ',)])
    def test_valid_patterns(self, value):
        assert valid_patterns(value) == tuple(item.strip() for item in value)

    @pytest.mark.parametrize('value', ['prom/*', None, 3, {'a'}, ('a', 3), ('',), ('a', '  '), (None,), {'a': 1}])
    def test_a_value_that_is_no_list_of_patterns(self, value):
        with pytest.raises(ValueError, match='images_kept_by_prune'):
            valid_patterns(value)


class TestSelection:
    def test_what_goes_and_what_stays(self):
        old = Image('sha256:1', ('docker.io/sysreseval/base13:1.38',))
        new = Image('sha256:2', ('docker.io/sysreseval/base13:1.55',))
        used = Image('sha256:3', ('docker.io/sysreseval/netdev13:1.38',), True)
        site = Image('sha256:4', ('docker.io/prom/node-exporter:latest',))
        dangling = Image('sha256:5')
        dangling_used = Image('sha256:6', (), True)
        selection = select([old, new, used, site, dangling, dangling_used],
                           ['sysreseval/base13:1.55', 'sysreseval/netdev13:1.55'], ['prom/*'])
        assert selection.to_remove == [old, dangling]
        assert selection.in_use == [used, dangling_used]
        assert selection.by_pattern == [(site, 'prom/*')]
        assert selection.named == [new]

    def test_an_image_one_of_whose_names_is_kept_is_left_whole(self):
        image = Image('sha256:1', ('sysreseval/base13:1.38', 'sysreseval/base13:1.55'))
        assert select([image], ['sysreseval/base13:1.55']).named == [image]
        assert select([image], ['sysreseval/base13:1.54']).to_remove == [image]

    def test_a_named_image_in_use_is_a_named_image(self):
        image = Image('sha256:1', ('debian:12',), True)
        selection = select([image], ['debian:12'], ['*'])
        assert selection.named == [image] and not selection.in_use and not selection.by_pattern

    def test_in_use_comes_before_the_patterns(self):
        image = Image('sha256:1', ('debian:12',), True)
        selection = select([image], [], ['*'])
        assert selection.in_use == [image] and not selection.by_pattern

    def test_the_names_are_compared_in_one_form(self):
        stored = [Image('sha256:1', ('docker.io/library/debian:12',)), Image('sha256:2', ('alpine:latest',)),
                  Image('sha256:3', ('docker.io/library/debian:11',))]
        selection = select(stored, ['debian:12', 'docker.io/library/alpine'])
        assert selection.named == stored[:2] and selection.to_remove == stored[2:]

    def test_an_image_a_lab_names_by_its_digest(self):
        image = Image('sha256:1', (), False, (f'docker.io/library/debian@{DIGEST}',))
        assert select([image], [f'debian@{DIGEST}']).named == [image]
        assert select([image], ['debian:12']).to_remove == [image]
        assert select([image], [], ['debian']).by_pattern == [(image, 'debian')]

    def test_nothing_kept_and_nothing_stored(self):
        assert select([], ['debian:12'], ['*']) == ([], [], [], [])
        image = Image('sha256:1', ('debian:12',))
        assert select([image], []).to_remove == [image]

    def test_the_images_of_the_engines(self):
        """What ``Engine.stored_images`` gives is what the selection reads."""
        image = StoredImage('sha256:1', ['debian:12'], False)
        assert image.digests == ()
        assert select([image], []).to_remove == [image]
        assert select([StoredImage('sha256:1', [], True, ['debian@' + DIGEST])], []).in_use


class TestWhatIsRemoved:
    @pytest.mark.parametrize('image, removed', [
        (Image('sha256:1', ('debian:12',)), ['debian:12']),
        (Image('sha256:1', ('debian:12', 'debian:latest')), ['debian:12', 'debian:latest']),
        (Image('sha256:1'), ['sha256:1']),
        # the digest of the repository of its name goes with the name
        (Image('sha256:1', ('debian:12',), False, (f'debian@{DIGEST}',)), ['debian:12']),
        (Image('sha256:1', ('docker.io/library/debian:12',), False, (f'debian@{DIGEST}',)),
         ['docker.io/library/debian:12']),
        # named by a digest alone, or by one of another repository as well: by its id at the end
        (Image('sha256:1', (), False, (f'debian@{DIGEST}',)), ['sha256:1']),
        (Image('sha256:1', ('debian:12',), False, (f'debian@{DIGEST}', f'mirror.example.org/debian@{DIGEST}')),
         ['debian:12', 'sha256:1']),
    ])
    def test_references_to_remove(self, image, removed):
        assert image_prune.references_to_remove(image) == removed


class TestLabels:
    def test_label(self):
        assert image_prune.label(Image('sha256:1', ('debian:12', 'debian:latest'))) == 'debian:12'
        assert image_prune.label(Image('sha256:1', (), False, (f'debian@{DIGEST}',))) == f'debian@{DIGEST}'
        assert image_prune.label(Image('sha256:' + '0123456789abcdef' * 4)) == 'image 0123456789ab (no name)'
        assert image_prune.label(Image('0123456789abcdef' * 4)) == 'image 0123456789ab (no name)'
