"""Tests for Data0 serialization, ips/nets/macs containers, type enforcement, and Flavor0."""
import json
import threading
import types
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv4Network

import msgpack
import pytest
from netaddr import EUI

from SRE.lib_sre import Data0, Flavor0


# ---------------------------------------------------------------------------
# Minimal concrete subclasses used across these tests
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class SimpleData(Data0):
    value: int = 0
    name: str = ''

    @classmethod
    def generate(cls):
        return cls(value=42, name='test')


@dataclass(slots=True)
class NestedData(Data0):
    inner: SimpleData = None
    count: int = 0

    @classmethod
    def generate(cls):
        return cls(inner=SimpleData(value=7, name='inner'), count=3)


# ---------------------------------------------------------------------------
# ips / nets auto-injection
# ---------------------------------------------------------------------------

class TestContainersInjected:
    def test_ips_and_nets_present_after_init(self):
        d = SimpleData()
        assert hasattr(d, 'ips')
        assert hasattr(d, 'nets')
        assert hasattr(d, 'macs')

    def test_ips_empty_by_default(self):
        d = SimpleData()
        assert d.ips.__dict__ == {}
        assert d.nets.__dict__ == {}
        assert d.macs.__dict__ == {}

    def test_ips_type_enforcement(self):
        d = SimpleData()
        with pytest.raises(TypeError):
            d.ips.router = '192.168.1.1'       # str not accepted

    def test_nets_type_enforcement(self):
        d = SimpleData()
        with pytest.raises(TypeError):
            d.nets.lan = '10.0.0.0/24'         # str not accepted

    def test_ips_accepts_ipv4interface(self):
        d = SimpleData()
        d.ips.router = IPv4Interface('192.168.1.1/24')
        assert d.ips.router == IPv4Interface('192.168.1.1/24')

    def test_nets_accepts_ipv4network(self):
        d = SimpleData()
        d.nets.lan = IPv4Network('10.0.0.0/24')
        assert d.nets.lan == IPv4Network('10.0.0.0/24')

    def test_macs_type_enforcement(self):
        d = SimpleData()
        with pytest.raises(TypeError):
            d.macs.m1 = '00:1a:2b:3c:4d:5e'   # str not accepted

    def test_macs_rejects_int(self):
        d = SimpleData()
        with pytest.raises(TypeError):
            d.macs.m1 = 0x001a2b3c4d5e

    def test_macs_accepts_eui(self):
        d = SimpleData()
        d.macs.m1 = EUI('00:1a:2b:3c:4d:5e')
        assert d.macs.m1 == EUI('00:1a:2b:3c:4d:5e')

    def test_macs_multiple_attributes(self):
        d = SimpleData()
        d.macs.m1 = EUI('aa:bb:cc:dd:ee:ff')
        d.macs.m2 = EUI('11:22:33:44:55:66')
        assert len(d.macs.__dict__) == 2


# ---------------------------------------------------------------------------
# to_dict / from_dict
# ---------------------------------------------------------------------------

class TestDictRoundtrip:
    def test_basic_fields(self):
        d = SimpleData(value=10, name='hello')
        d2 = SimpleData.from_dict(d.to_dict())
        assert d2.value == 10
        assert d2.name == 'hello'

    def test_ips_preserved(self):
        d = SimpleData()
        d.ips.gw = IPv4Interface('172.16.0.1/24')
        d2 = SimpleData.from_dict(d.to_dict())
        assert d2.ips.gw == IPv4Interface('172.16.0.1/24')

    def test_nets_preserved(self):
        d = SimpleData()
        d.nets.mgmt = IPv4Network('172.16.0.0/16')
        d2 = SimpleData.from_dict(d.to_dict())
        assert d2.nets.mgmt == IPv4Network('172.16.0.0/16')

    def test_macs_preserved(self):
        d = SimpleData()
        d.macs.m1 = EUI('00:1a:2b:3c:4d:5e')
        d2 = SimpleData.from_dict(d.to_dict())
        assert d2.macs.m1 == EUI('00:1a:2b:3c:4d:5e')

    def test_multiple_macs(self):
        d = SimpleData()
        d.macs.m1 = EUI('aa:bb:cc:dd:ee:ff')
        d.macs.m2 = EUI('11:22:33:44:55:66')
        d2 = SimpleData.from_dict(d.to_dict())
        assert d2.macs.m1 == EUI('aa:bb:cc:dd:ee:ff')
        assert d2.macs.m2 == EUI('11:22:33:44:55:66')

    def test_macs_empty_by_default_in_dict(self):
        d = SimpleData()
        assert d.to_dict()['macs'] == {}

    def test_multiple_ips_and_nets(self):
        d = SimpleData()
        d.ips.a = IPv4Interface('1.2.3.4/24')
        d.ips.b = IPv4Interface('5.6.7.8/16')
        d.nets.x = IPv4Network('192.168.0.0/24')
        d.nets.y = IPv4Network('10.0.0.0/8')
        d2 = SimpleData.from_dict(d.to_dict())
        assert d2.ips.a == IPv4Interface('1.2.3.4/24')
        assert d2.ips.b == IPv4Interface('5.6.7.8/16')
        assert d2.nets.x == IPv4Network('192.168.0.0/24')
        assert d2.nets.y == IPv4Network('10.0.0.0/8')

    def test_nested_data0(self):
        d = NestedData.generate()
        d2 = NestedData.from_dict(d.to_dict())
        assert isinstance(d2.inner, SimpleData)
        assert d2.inner.value == 7
        assert d2.count == 3


# ---------------------------------------------------------------------------
# to_json / from_json
# ---------------------------------------------------------------------------

class TestJsonRoundtrip:
    def test_polymorphic_from_json(self):
        """Data0.from_json resolves the concrete class via the registry."""
        d = SimpleData(value=99, name='roundtrip')
        d.ips.gw = IPv4Interface('172.16.0.1/24')
        d2 = Data0.from_json(d.to_json())
        assert isinstance(d2, SimpleData)
        assert d2.value == 99
        assert d2.ips.gw == IPv4Interface('172.16.0.1/24')

    def test_json_contains_type_key(self):
        import json
        d = SimpleData(value=1)
        obj = json.loads(d.to_json())
        assert '__type__' in obj
        assert 'data' in obj

    def test_nested_json_roundtrip(self):
        d = NestedData.generate()
        d.inner.ips.host = IPv4Interface('10.0.0.10/24')
        d2 = Data0.from_json(d.to_json())
        assert d2.inner.value == 7


# ---------------------------------------------------------------------------
# pack / unpack (msgpack)
# ---------------------------------------------------------------------------

class TestMsgpackRoundtrip:
    def test_basic(self):
        d = SimpleData(value=5, name='packed')
        d.ips.host = IPv4Interface('10.0.0.5/24')
        blob = d.pack()
        d2 = Data0.unpack(blob)
        assert isinstance(d2, SimpleData)
        assert d2.value == 5
        assert d2.ips.host == IPv4Interface('10.0.0.5/24')

    def test_macs_preserved(self):
        d = SimpleData(value=3, name='packed')
        d.macs.m1 = EUI('de:ad:be:ef:00:01')
        blob = d.pack()
        d2 = Data0.unpack(blob)
        assert d2.macs.m1 == EUI('de:ad:be:ef:00:01')

    def test_empty_ips_nets(self):
        d = SimpleData(value=0, name='')
        blob = d.pack()
        d2 = Data0.unpack(blob)
        assert d2.ips.__dict__ == {}
        assert d2.nets.__dict__ == {}
        assert d2.macs.__dict__ == {}


# ---------------------------------------------------------------------------
# Flavor0 subclasses used across flavor tests
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class SimpleFlavor(Flavor0):
    level: int = 0
    name: str = ''


@dataclass(slots=True)
class BoolFlavor(Flavor0):
    enabled: bool = False
    count: int = 0


@dataclass(slots=True)
class RestrictedFlavor(Flavor0):
    nb: int = 0

    def allowed_by_user(self):
        if self.nb < 10:
            return True, ""
        return False, "too high"


# ---------------------------------------------------------------------------
# Flavor0 registry
# ---------------------------------------------------------------------------

class TestFlavorRegistry:
    def test_subclass_registered(self):
        key = f"{SimpleFlavor.__module__}.{SimpleFlavor.__qualname__}"
        assert key in Flavor0._registry
        assert Flavor0._registry[key] is SimpleFlavor

    def test_type_key_attribute(self):
        assert SimpleFlavor._type_key == f"{SimpleFlavor.__module__}.{SimpleFlavor.__qualname__}"

    def test_multiple_subclasses_registered_independently(self):
        key1 = f"{SimpleFlavor.__module__}.{SimpleFlavor.__qualname__}"
        key2 = f"{BoolFlavor.__module__}.{BoolFlavor.__qualname__}"
        assert Flavor0._registry[key1] is SimpleFlavor
        assert Flavor0._registry[key2] is BoolFlavor


# ---------------------------------------------------------------------------
# Flavor0 to_dict / from_dict
# ---------------------------------------------------------------------------

class TestFlavorDictRoundtrip:
    def test_basic_fields(self):
        f = SimpleFlavor(level=3, name='hard')
        d = f.to_dict()
        assert d['level'] == 3
        assert d['name'] == 'hard'

    def test_from_dict_restores_fields(self):
        f = SimpleFlavor(level=7, name='easy')
        f2 = SimpleFlavor.from_dict(f.to_dict())
        assert f2.level == 7
        assert f2.name == 'easy'

    def test_bool_field_roundtrip(self):
        f = BoolFlavor(enabled=True, count=5)
        f2 = BoolFlavor.from_dict(f.to_dict())
        assert f2.enabled is True
        assert f2.count == 5

    def test_default_values(self):
        f = SimpleFlavor()
        f2 = SimpleFlavor.from_dict(f.to_dict())
        assert f2.level == 0
        assert f2.name == ''


# ---------------------------------------------------------------------------
# Flavor0 from_form_dict: type coercion
# ---------------------------------------------------------------------------

class TestFlavorFromFormDict:
    def test_int_coerced_from_string(self):
        f = SimpleFlavor.from_form_dict({'level': '5', 'name': 'x'})
        assert f.level == 5
        assert isinstance(f.level, int)

    def test_string_field_unchanged(self):
        f = SimpleFlavor.from_form_dict({'level': '0', 'name': 'hello'})
        assert f.name == 'hello'

    def test_bool_true_variants(self):
        for val in ('true', 'True', '1', 'yes'):
            f = BoolFlavor.from_form_dict({'enabled': val, 'count': '0'})
            assert f.enabled is True, f"Expected True for {val!r}"

    def test_bool_false_variants(self):
        for val in ('false', 'False', '0', 'no'):
            f = BoolFlavor.from_form_dict({'enabled': val, 'count': '0'})
            assert f.enabled is False, f"Expected False for {val!r}"

    def test_already_correct_type_not_recoerced(self):
        f = SimpleFlavor.from_form_dict({'level': 9, 'name': 'ok'})
        assert f.level == 9

    def test_extra_keys_set_as_attributes(self):
        f = SimpleFlavor.from_form_dict({'level': '1', 'name': 'x', 'option2': 'B'})
        assert f.option2 == 'B'

    def test_extra_keys_not_in_dataclass_fields(self):
        from dataclasses import fields
        f = SimpleFlavor.from_form_dict({'level': '1', 'name': 'x', 'extra': 'val'})
        field_names = {field.name for field in fields(SimpleFlavor)}
        assert 'extra' not in field_names
        assert f.extra == 'val'

    def test_missing_keys_use_defaults(self):
        f = SimpleFlavor.from_form_dict({'level': '3'})
        assert f.name == ''   # default preserved


# ---------------------------------------------------------------------------
# Flavor0 allowed_by_user
# ---------------------------------------------------------------------------

class TestFlavorAllowedByUser:
    def test_default_always_allowed(self):
        f = SimpleFlavor(level=0)
        ok, msg = f.allowed_by_user()
        assert ok is True
        assert msg == ""

    def test_override_allowed(self):
        f = RestrictedFlavor(nb=5)
        ok, msg = f.allowed_by_user()
        assert ok is True
        assert msg == ""

    def test_override_denied(self):
        f = RestrictedFlavor(nb=10)
        ok, msg = f.allowed_by_user()
        assert ok is False
        assert msg != ""

    def test_boundary_just_below_limit(self):
        f = RestrictedFlavor(nb=9)
        ok, _ = f.allowed_by_user()
        assert ok is True

    def test_boundary_at_limit(self):
        f = RestrictedFlavor(nb=10)
        ok, _ = f.allowed_by_user()
        assert ok is False


# ---------------------------------------------------------------------------
# Helpers for hook tests
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class HookedData(Data0):
    """Concrete Data0 subclass that records compute_pre/post_generate calls."""
    value: int = 0

    @classmethod
    def generate(cls, flavor=None):
        return cls(value=7)

    @classmethod
    def compute_pre_generate(cls, flavor=None):
        cls._pre_calls.append(flavor)

    def compute_post_generate(self):
        type(self)._post_calls.append(self.value)


HookedData._pre_calls = []
HookedData._post_calls = []


@dataclass(slots=True)
class WrapperData(Data0):
    """Outer Data0 that embeds a HookedData field to test nested behaviour."""
    inner: HookedData = None

    @classmethod
    def generate(cls):
        return cls(inner=HookedData(value=99))


@pytest.fixture(autouse=False)
def clear_hook_calls():
    """Reset HookedData call logs before each hook test."""
    HookedData._pre_calls.clear()
    HookedData._post_calls.clear()
    yield


# ---------------------------------------------------------------------------
# compute_pre_generate / compute_post_generate — default no-ops
# ---------------------------------------------------------------------------

class TestComputeHooksDefaults:
    def test_pre_default_noop(self):
        d = SimpleData(value=1)
        assert SimpleData.compute_pre_generate(None) is None

    def test_post_default_noop(self):
        d = SimpleData(value=1)
        assert d.compute_post_generate() is None

    def test_pre_default_accepts_flavor(self):
        f = SimpleFlavor(level=1)
        assert SimpleData.compute_pre_generate(f) is None


# ---------------------------------------------------------------------------
# compute_pre_generate / compute_post_generate — called by from_json
# ---------------------------------------------------------------------------

class TestComputeHooksFromJson:
    def test_both_hooks_called(self, clear_hook_calls):
        d = HookedData(value=3)
        Data0.from_json(d.to_json())
        assert len(HookedData._pre_calls) == 1
        assert len(HookedData._post_calls) == 1

    def test_pre_called_before_post(self, clear_hook_calls):
        order = []
        original_pre = HookedData.compute_pre_generate
        original_post = HookedData.compute_post_generate
        HookedData.compute_pre_generate = classmethod(lambda cls, flavor=None: order.append('pre'))
        HookedData.compute_post_generate = lambda self: order.append('post')
        try:
            Data0.from_json(HookedData(value=1).to_json())
        finally:
            HookedData.compute_pre_generate = original_pre
            HookedData.compute_post_generate = original_post
        assert order == ['pre', 'post']

    def test_pre_receives_none_when_no_flavor(self, clear_hook_calls):
        d = HookedData(value=5)
        Data0.from_json(d.to_json())
        assert HookedData._pre_calls[0] is None

    def test_pre_receives_flavor_when_present(self, clear_hook_calls):
        d = HookedData(value=5)
        f = SimpleFlavor(level=9, name='x')
        object.__setattr__(d, 'flavor', f)
        Data0.from_json(d.to_json())
        received = HookedData._pre_calls[0]
        assert isinstance(received, SimpleFlavor)
        assert received.level == 9

    def test_post_sees_correct_field_value(self, clear_hook_calls):
        d = HookedData(value=42)
        Data0.from_json(d.to_json())
        assert HookedData._post_calls[0] == 42

    def test_nested_data_does_not_trigger_outer_hooks(self, clear_hook_calls):
        """HookedData embedded in a WrapperData must not fire HookedData hooks."""
        w = WrapperData(inner=HookedData(value=99))
        Data0.from_json(w.to_json())
        assert HookedData._pre_calls == []
        assert HookedData._post_calls == []

    def test_from_dict_alone_does_not_call_hooks(self, clear_hook_calls):
        d = HookedData(value=3)
        HookedData.from_dict(d.to_dict())
        assert HookedData._pre_calls == []
        assert HookedData._post_calls == []


# ---------------------------------------------------------------------------
# compute_pre_generate / compute_post_generate — called by load_from_json_file
# ---------------------------------------------------------------------------

class TestComputeHooksLoadFromJsonFile:
    def test_both_hooks_called(self, clear_hook_calls, tmp_path):
        path = tmp_path / "data.json"
        d = HookedData(value=11)
        d.save_to_json_file(path)
        Data0.load_from_json_file(path)
        assert len(HookedData._pre_calls) == 1
        assert len(HookedData._post_calls) == 1

    def test_pre_receives_flavor(self, clear_hook_calls, tmp_path):
        path = tmp_path / "data.json"
        d = HookedData(value=11)
        f = SimpleFlavor(level=3, name='y')
        object.__setattr__(d, 'flavor', f)
        d.save_to_json_file(path)
        Data0.load_from_json_file(path)
        received = HookedData._pre_calls[0]
        assert isinstance(received, SimpleFlavor)
        assert received.level == 3

    def test_post_sees_correct_value(self, clear_hook_calls, tmp_path):
        path = tmp_path / "data.json"
        HookedData(value=77).save_to_json_file(path)
        Data0.load_from_json_file(path)
        assert HookedData._post_calls[0] == 77


# ---------------------------------------------------------------------------
# compute_pre_generate / compute_post_generate — called by unpack
# ---------------------------------------------------------------------------

class TestComputeHooksUnpack:
    def test_both_hooks_called(self, clear_hook_calls):
        blob = HookedData(value=8).pack()
        Data0.unpack(blob)
        assert len(HookedData._pre_calls) == 1
        assert len(HookedData._post_calls) == 1

    def test_pre_receives_none_flavor(self, clear_hook_calls):
        blob = HookedData(value=8).pack()
        Data0.unpack(blob)
        assert HookedData._pre_calls[0] is None

    def test_pre_receives_flavor_when_present(self, clear_hook_calls):
        d = HookedData(value=8)
        f = SimpleFlavor(level=5, name='z')
        object.__setattr__(d, 'flavor', f)
        Data0.unpack(d.pack())
        received = HookedData._pre_calls[0]
        assert isinstance(received, SimpleFlavor)
        assert received.level == 5

    def test_post_sees_correct_value(self, clear_hook_calls):
        Data0.unpack(HookedData(value=55).pack())
        assert HookedData._post_calls[0] == 55


# ---------------------------------------------------------------------------
# Helpers for flavor / lifecycle tests
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class PreGenData(Data0):
    """Records what flavor compute_pre_generate received; stores topology class-attr."""
    value: int = 0

    @classmethod
    def compute_pre_generate(cls, flavor=None):
        size = flavor.level if flavor is not None else 0
        cls.topology = {'net0': list(range(size))}
        cls.machine_specs = {f'm{i}': {} for i in range(size)}


@dataclass(slots=True)
class PostGenData(Data0):
    """Sets a derived instance attr in compute_post_generate."""
    value: int = 0

    def compute_post_generate(self):
        object.__setattr__(self, 'doubled', self.value * 2)


@dataclass(slots=True)
class DynAttrData(Data0):
    """Sets topology/machine_specs as dynamic instance attrs in generate()."""
    @classmethod
    def generate(cls, flavor=None):
        data = cls()
        data.topology = {'net0': ['m1', 'm2']}
        data.machine_specs = {'m1': {}, 'm2': {}}
        return data


@dataclass(slots=True)
class DeclaredFieldData(Data0):
    """Declares topology as a real dataclass field so it IS serialised."""
    topology: dict = None

    @classmethod
    def generate(cls):
        data = cls()
        data.topology = {'net0': ['m1']}
        return data


# ---------------------------------------------------------------------------
# Flavor lifecycle: state at each stage
# ---------------------------------------------------------------------------

class TestFlavorLifecycle:
    def test_flavor_none_by_default_after_init(self):
        """Fresh Data0 instance always has flavor=None from __post_init__."""
        d = SimpleData(value=1)
        assert d.flavor is None

    def test_flavor_none_after_generate_when_not_stored(self):
        """generate() that uses flavor locally but doesn't store it leaves flavor=None."""
        @dataclass(slots=True)
        class LocalData(Data0):
            value: int = 0
            @classmethod
            def generate(cls, flavor=None):
                if flavor is None:
                    flavor = SimpleFlavor(level=3)
                return cls(value=flavor.level)  # flavor used but NOT stored

        data = LocalData.generate()
        assert data.flavor is None

    def test_flavor_accessible_after_explicit_store(self):
        """object.__setattr__ stores flavor; data.flavor then returns it."""
        d = SimpleData(value=1)
        f = SimpleFlavor(level=5, name='stored')
        object.__setattr__(d, 'flavor', f)
        assert d.flavor is f
        assert d.flavor.level == 5

    def test_flavor_absent_from_to_dict_when_none(self):
        """flavor=None is not written to to_dict output."""
        d = SimpleData(value=1)
        assert 'flavor' not in d.to_dict()

    def test_flavor_present_in_to_dict_when_set(self):
        """Stored flavor appears in to_dict output."""
        d = SimpleData(value=1)
        object.__setattr__(d, 'flavor', SimpleFlavor(level=2, name='x'))
        assert 'flavor' in d.to_dict()

    def test_flavor_survives_json_roundtrip(self):
        """Flavor stored on data is fully preserved through to_json → from_json."""
        d = HookedData(value=10)
        object.__setattr__(d, 'flavor', SimpleFlavor(level=7, name='round'))
        d2 = Data0.from_json(d.to_json())
        assert d2.flavor is not None
        assert isinstance(d2.flavor, SimpleFlavor)
        assert d2.flavor.level == 7
        assert d2.flavor.name == 'round'

    def test_compute_pre_generate_gets_none_when_flavor_not_stored(self, clear_hook_calls):
        """compute_pre_generate is called with None when data.flavor was not stored."""
        d = HookedData(value=3)
        assert d.flavor is None
        Data0.from_json(d.to_json())
        assert HookedData._pre_calls[0] is None

    def test_compute_pre_generate_gets_stored_flavor_after_roundtrip(self, clear_hook_calls):
        """compute_pre_generate receives the stored flavor on deserialization."""
        d = HookedData(value=3)
        f = SimpleFlavor(level=4, name='stored')
        object.__setattr__(d, 'flavor', f)
        Data0.from_json(d.to_json())
        received = HookedData._pre_calls[0]
        assert isinstance(received, SimpleFlavor)
        assert received.level == 4

    def test_flavor_survives_file_roundtrip(self, tmp_path):
        """Flavor stored on data survives save_to_json_file → load_from_json_file."""
        d = HookedData(value=20)
        object.__setattr__(d, 'flavor', SimpleFlavor(level=9, name='file'))
        path = tmp_path / 'data.json'
        d.save_to_json_file(path)
        d2 = Data0.load_from_json_file(path)
        assert isinstance(d2.flavor, SimpleFlavor)
        assert d2.flavor.level == 9

    def test_flavor_survives_msgpack_roundtrip(self):
        """Flavor stored on data survives pack → unpack."""
        d = HookedData(value=5)
        object.__setattr__(d, 'flavor', SimpleFlavor(level=3, name='pack'))
        d2 = Data0.unpack(d.pack())
        assert isinstance(d2.flavor, SimpleFlavor)
        assert d2.flavor.level == 3


# ---------------------------------------------------------------------------
# compute_pre_generate: class-level attributes
# ---------------------------------------------------------------------------

class TestComputePreGenerateClassAttrs:
    def test_class_attr_accessible_via_instance(self):
        """Class attr set by compute_pre_generate is readable through a data instance."""
        PreGenData.compute_pre_generate(SimpleFlavor(level=2))
        data = PreGenData()
        assert data.topology == {'net0': [0, 1]}
        assert data.machine_specs == {'m0': {}, 'm1': {}}

    def test_class_attr_not_in_instance_dict(self):
        """Class attrs from compute_pre_generate are NOT in the instance's __dict__."""
        PreGenData.compute_pre_generate(SimpleFlavor(level=1))
        data = PreGenData()
        assert 'topology' not in data.__dict__
        assert 'machine_specs' not in data.__dict__

    def test_class_attr_accessible_via_getattr(self):
        """getattr on the instance finds the class attr set by compute_pre_generate."""
        PreGenData.compute_pre_generate(SimpleFlavor(level=3))
        data = PreGenData()
        assert getattr(data, 'topology', None) is not None
        assert len(data.topology['net0']) == 3

    def test_class_attr_default_when_flavor_none(self):
        """compute_pre_generate(None) uses its own default (level=0 → empty topology)."""
        PreGenData.compute_pre_generate(None)
        data = PreGenData()
        assert data.topology == {'net0': []}

    def test_class_attr_restored_after_json_roundtrip(self):
        """Class attr is re-set by compute_pre_generate on deserialization."""
        data = PreGenData(value=1)
        f = SimpleFlavor(level=2)
        object.__setattr__(data, 'flavor', f)
        PreGenData.compute_pre_generate(f)

        data2 = Data0.from_json(data.to_json())
        # compute_pre_generate(SimpleFlavor(level=2)) was called → topology has 2 entries
        assert data2.topology == {'net0': [0, 1]}

    def test_class_attr_not_in_to_dict(self):
        """Class attrs are not declared fields and do not appear in to_dict."""
        PreGenData.compute_pre_generate(SimpleFlavor(level=1))
        data = PreGenData(value=5)
        assert 'topology' not in data.to_dict()
        assert 'machine_specs' not in data.to_dict()


# ---------------------------------------------------------------------------
# compute_post_generate: instance-level derived attributes
# ---------------------------------------------------------------------------

class TestComputePostGenerateInstanceAttrs:
    def test_instance_attr_set_by_post_generate(self):
        """compute_post_generate derives and stores an instance attr."""
        data = PostGenData(value=5)
        data.compute_post_generate()
        assert data.doubled == 10

    def test_instance_attr_in_instance_dict(self):
        """Dynamic instance attr from compute_post_generate is in __dict__."""
        data = PostGenData(value=3)
        data.compute_post_generate()
        assert 'doubled' in data.__dict__

    def test_instance_attr_not_in_to_dict(self):
        """Dynamic instance attr is not a declared field — absent from to_dict."""
        data = PostGenData(value=4)
        data.compute_post_generate()
        assert 'doubled' not in data.to_dict()

    def test_instance_attr_re_derived_after_json_roundtrip(self):
        """compute_post_generate runs on deserialization and re-sets the instance attr."""
        data = PostGenData(value=7)
        data2 = Data0.from_json(data.to_json())
        assert data2.doubled == 14

    def test_instance_attr_re_derived_after_file_roundtrip(self, tmp_path):
        """compute_post_generate runs after load_from_json_file."""
        path = tmp_path / 'data.json'
        PostGenData(value=6).save_to_json_file(path)
        data2 = Data0.load_from_json_file(path)
        assert data2.doubled == 12

    def test_instance_attr_re_derived_after_msgpack_roundtrip(self):
        """compute_post_generate runs after unpack."""
        data2 = Data0.unpack(PostGenData(value=8).pack())
        assert data2.doubled == 16


# ---------------------------------------------------------------------------
# generate(): dynamic instance attrs vs declared fields
# ---------------------------------------------------------------------------

class TestGenerateInstanceAttrs:
    def test_dynamic_attr_in_instance_dict(self):
        """Dynamic attr set in generate() lives in __dict__ on a slots Data."""
        data = DynAttrData.generate()
        assert 'topology' in data.__dict__
        assert data.topology == {'net0': ['m1', 'm2']}

    def test_dynamic_attr_accessible_via_getattr(self):
        """getattr finds dynamic instance attrs set in generate()."""
        data = DynAttrData.generate()
        assert getattr(data, 'topology', None) == {'net0': ['m1', 'm2']}
        assert getattr(data, 'machine_specs', None) == {'m1': {}, 'm2': {}}

    def test_dynamic_attr_not_in_to_dict(self):
        """Dynamic attrs set in generate() are NOT serialised (not declared fields)."""
        data = DynAttrData.generate()
        d = data.to_dict()
        assert 'topology' not in d
        assert 'machine_specs' not in d

    def test_declared_field_is_in_to_dict(self):
        """Declared dataclass field IS serialised by to_dict."""
        data = DeclaredFieldData.generate()
        assert data.to_dict()['topology'] == {'net0': ['m1']}

    def test_declared_field_survives_json_roundtrip(self):
        """Declared field survives to_json → from_json."""
        data = DeclaredFieldData.generate()
        data2 = Data0.from_json(data.to_json())
        assert isinstance(data2, DeclaredFieldData)
        assert data2.topology == {'net0': ['m1']}

    def test_declared_field_survives_file_roundtrip(self, tmp_path):
        """Declared field survives save_to_json_file → load_from_json_file."""
        path = tmp_path / 'data.json'
        DeclaredFieldData.generate().save_to_json_file(path)
        data2 = Data0.load_from_json_file(path)
        assert data2.topology == {'net0': ['m1']}

    def test_declared_field_survives_msgpack_roundtrip(self):
        """Declared field survives pack → unpack."""
        data2 = Data0.unpack(DeclaredFieldData.generate().pack())
        assert data2.topology == {'net0': ['m1']}


# ---------------------------------------------------------------------------
# IPv6 containers (ips6 / nets6) and standalone field encoding
# ---------------------------------------------------------------------------

from ipaddress import IPv6Address, IPv6Interface, IPv6Network  # noqa: E402


@dataclass(slots=True)
class FieldData(Data0):
    iface4: IPv4Interface = IPv4Interface('10.0.0.1/24')
    iface6: IPv6Interface = IPv6Interface('2001:db8::1/64')
    addr4: IPv4Address = IPv4Address('10.0.0.2')
    addr6: IPv6Address = IPv6Address('2001:db8::2')
    net4: IPv4Network = IPv4Network('10.0.0.0/24')
    net6: IPv6Network = IPv6Network('2001:db8::/64')
    mac: EUI = None
    inner: SimpleData = None


@dataclass
class IfaceFlavor(Flavor0):
    gw: IPv4Interface = IPv4Interface('10.0.0.254/24')
    flavor_form = ""


class TestIPv6Containers:
    def test_ips6_and_nets6_injected_and_empty(self):
        d = SimpleData()
        assert d.ips6.__dict__ == {} and d.nets6.__dict__ == {}

    def test_ips6_accepts_only_ipv6_interface(self):
        d = SimpleData()
        d.ips6.router = IPv6Interface('2001:db8::1/64')
        assert d.ips6['router'] == IPv6Interface('2001:db8::1/64')
        for bad in ('2001:db8::1/64', IPv4Interface('10.0.0.1/24'), IPv6Address('2001:db8::1'),
                    IPv6Network('2001:db8::/64')):
            with pytest.raises(TypeError, match='expected IPv6Interface'):
                d.ips6.x = bad

    def test_nets6_accepts_only_ipv6_network(self):
        d = SimpleData()
        d.nets6.lan = IPv6Network('2001:db8::/64')
        for bad in ('2001:db8::/64', IPv4Network('10.0.0.0/24'), IPv6Interface('2001:db8::1/64')):
            with pytest.raises(TypeError, match='expected IPv6Network'):
                d.nets6.x = bad

    def test_ipv4_containers_still_reject_ipv6(self):
        d = SimpleData()
        with pytest.raises(TypeError, match='expected IPv4Interface'):
            d.ips.r = IPv6Interface('2001:db8::1/64')
        with pytest.raises(TypeError, match='expected IPv4Network'):
            d.nets.r = IPv6Network('2001:db8::/64')

    def test_to_dict_always_has_ips6_nets6_keys(self):
        dd = SimpleData().to_dict()
        assert dd['ips6'] == {} and dd['nets6'] == {}

    def test_dict_roundtrip_mixed_families(self):
        d = SimpleData(value=1)
        d.ips.r = IPv4Interface('10.0.0.1/24')
        d.nets.lan = IPv4Network('10.0.0.0/24')
        d.ips6.r = IPv6Interface('2001:db8::1/64')
        d.ips6.pc = IPv6Interface('2001:db8::2/64')
        d.nets6.lan = IPv6Network('2001:db8::/64')
        dd = d.to_dict()
        assert dd['ips6'] == {'r': '2001:db8::1/64', 'pc': '2001:db8::2/64'}
        assert dd['nets6'] == {'lan': '2001:db8::/64'}
        d2 = SimpleData.from_dict(dd)
        assert d2.ips.r == IPv4Interface('10.0.0.1/24') and type(d2.ips.r) is IPv4Interface
        assert d2.ips6.r == IPv6Interface('2001:db8::1/64') and type(d2.ips6.r) is IPv6Interface
        assert d2.ips6.pc == IPv6Interface('2001:db8::2/64')
        assert d2.nets6.lan == IPv6Network('2001:db8::/64') and type(d2.nets6.lan) is IPv6Network
        assert d2.nets.lan == IPv4Network('10.0.0.0/24')

    def test_json_and_msgpack_roundtrip(self):
        d = SimpleData(value=2)
        d.ips6.r = IPv6Interface('fd00::1/64')
        d.nets6.lan = IPv6Network('fd00::/64')
        for d2 in (Data0.from_json(d.to_json()), Data0.unpack(d.pack())):
            assert d2.ips6.r == IPv6Interface('fd00::1/64')
            assert d2.nets6.lan == IPv6Network('fd00::/64')
            assert d2.value == 2

    def test_old_format_without_ips6_keys_loads(self):
        old = {'value': 3, 'name': 'n', 'ips': {'r': '10.0.0.1/24'}, 'nets': {'lan': '10.0.0.0/24'}, 'macs': {}}
        d = SimpleData.from_dict(old)
        assert d.ips.r == IPv4Interface('10.0.0.1/24')
        assert d.ips6.__dict__ == {} and d.nets6.__dict__ == {}

    def test_from_dict_ips6_rejects_ipv4_string(self):
        with pytest.raises(ValueError):
            SimpleData.from_dict({'value': 0, 'name': '', 'ips6': {'r': '10.0.0.1/24'}})


class TestStandaloneFields:
    def test_markers(self):
        d = FieldData(mac=EUI('00:11:22:33:44:55'), inner=SimpleData(value=1))
        dd = d.to_dict()
        assert dd['iface4'] == {'__iface__': '10.0.0.1/24'}
        assert dd['iface6'] == {'__iface__': '2001:db8::1/64'}
        assert dd['addr4'] == {'__ip__': '10.0.0.2'}
        assert dd['addr6'] == {'__ip__': '2001:db8::2'}
        assert dd['net4'] == {'__net__': '10.0.0.0/24'}
        assert dd['net6'] == {'__net__': '2001:db8::/64'}
        assert dd['mac'] == {'__mac__': '00-11-22-33-44-55'}
        assert dd['inner']['__type__'].endswith('SimpleData')

    def test_exact_types_after_reload(self):
        d = FieldData(mac=EUI('00:11:22:33:44:55'), inner=SimpleData(value=1))
        for d2 in (FieldData.from_dict(d.to_dict()), Data0.from_json(d.to_json()), Data0.unpack(d.pack())):
            assert type(d2.iface4) is IPv4Interface and d2.iface4 == d.iface4
            assert type(d2.iface6) is IPv6Interface and d2.iface6 == d.iface6
            assert type(d2.addr4) is IPv4Address and type(d2.addr6) is IPv6Address
            assert type(d2.net4) is IPv4Network and type(d2.net6) is IPv6Network
            assert type(d2.mac) is EUI and d2.mac == d.mac
            assert isinstance(d2.inner, SimpleData) and d2.inner.value == 1

    def test_interface_field_json_roundtrip_regression(self):
        """Before: encoded as __ip__ with a prefix, ip_address() raised ValueError on reload."""
        d = FieldData()
        s = d.to_json()
        assert '"__iface__"' in s
        assert Data0.from_json(s).iface4 == IPv4Interface('10.0.0.1/24')

    def test_flavor_interface_field_roundtrip(self):
        f = IfaceFlavor(gw=IPv4Interface('10.0.0.1/24'))
        assert f.to_dict()['gw'] == {'__iface__': '10.0.0.1/24'}
        assert IfaceFlavor.from_dict(f.to_dict()).gw == IPv4Interface('10.0.0.1/24')
        d = SimpleData(value=1)
        object.__setattr__(d, 'flavor', f)
        d2 = Data0.from_json(d.to_json())
        assert d2.flavor.gw == IPv4Interface('10.0.0.1/24') and type(d2.flavor.gw) is IPv4Interface


# ---------------------------------------------------------------------------
# Two classes under one key: the lab each thread imported
# ---------------------------------------------------------------------------

# Every lab file is imported under one module name, so the classes of two labs have the same
# keys.  A stand-in lab, executed once per import: the name of one field of its Data tells two
# labs apart, and its Data keeps on the class what the flavor says, as a lab does.
LAB_NAME = 'lab_of_a_thread'
LAB_TEXT = '''
from dataclasses import dataclass
from SRE.lib_sre import Data0, Flavor0


@dataclass(slots=True)
class Flavor(Flavor0):
    size: str = "small"


@dataclass(slots=True)
class Inner(Data0):
    value: int = 0


@dataclass(slots=True)
class Data(Data0):
    inner: Inner = None
    {field}: int = 0

    @classmethod
    def compute_pre_generate(cls, flavor=None):
        cls.size_of_the_class = flavor.size if flavor is not None else None
'''
DATA_KEY, INNER_KEY, FLAVOR_KEY = (f'{LAB_NAME}.{name}' for name in ('Data', 'Inner', 'Flavor'))


def import_lab(field: str) -> types.ModuleType:
    """The stand-in lab imported now, by the calling thread: new classes under the same keys."""
    module = types.ModuleType(LAB_NAME)
    exec(compile(LAB_TEXT.format(field=field), f'<the lab with {field}>', 'exec'), module.__dict__)
    return module


def data_of(lab, field: str, number: int, size: str):
    data = lab.Data(inner=lab.Inner(value=number), **{field: number})
    object.__setattr__(data, 'flavor', lab.Flavor(size=size))
    return data


def _through_a_file(data, tmp_path):
    path = tmp_path / f'data-{threading.get_ident()}.json'
    data.save_to_json_file(path)
    return type(data).load_from_json_file(path)         # (as the commands call it)


DECODERS = {
    'from_json': lambda data, tmp_path: Data0.from_json(data.to_json()),
    'from_json of the class of the lab': lambda data, tmp_path: type(data).from_json(data.to_json()),
    'unpack': lambda data, tmp_path: Data0.unpack(data.pack()),
    'load_from_json_file': _through_a_file,
}


def in_a_thread(work, *args):
    """What *work* returns, called in a thread of its own; its exception is raised here."""
    outcome = {}

    def run():
        try:
            outcome['value'] = work(*args)
        except BaseException as e:      # noqa: B902  (given to the caller)
            outcome['error'] = e
    thread = threading.Thread(target=run)
    thread.start()
    thread.join(20)
    assert not thread.is_alive()
    if 'error' in outcome:
        raise outcome['error']
    return outcome['value']


def each_in_its_thread(labs: list, work) -> list:
    """One thread per ``(field, size)`` of *labs*: it imports its lab, waits until every thread
    has imported its own, then calls ``work(lab, field, size)``.  What each call returned, in the
    order of *labs*; the exception of a thread is raised here."""
    imported = threading.Barrier(len(labs), timeout=20)
    outcomes = [None] * len(labs)

    def run(index, field, size):
        try:
            lab = import_lab(field)
            imported.wait()
            outcomes[index] = ('value', work(lab, field, size))
        except BaseException as e:      # noqa: B902  (given to the caller)
            imported.abort()
            outcomes[index] = ('error', e)
    threads = [threading.Thread(target=run, args=(index, field, size)) for index, (field, size) in enumerate(labs)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
        assert not thread.is_alive()
    for kind, value in outcomes:
        if kind == 'error':
            raise value
    return [value for _, value in outcomes]


def seen(decoded, lab, field) -> tuple:
    """Whether *decoded*, its nested value and its flavor are of the classes of *lab*; then its
    values and what its class and the class of *lab* keep of the flavor."""
    return (type(decoded) is lab.Data, type(decoded.inner) is lab.Inner, type(decoded.flavor) is lab.Flavor,
            getattr(decoded, field), decoded.inner.value, decoded.flavor.size,
            type(decoded).size_of_the_class, lab.Data.size_of_the_class)


class TestTheClassesOfAThread:
    """`sre eval-all`, `eval-exam` and `end-exam` import one lab per project, each in a thread:
    a thread decodes with the classes it registered itself."""

    @pytest.mark.parametrize('decoder', sorted(DECODERS))
    def test_two_labs_with_other_fields(self, decoder, tmp_path):
        def work(lab, field, size):
            return seen(DECODERS[decoder](data_of(lab, field, len(field), size), tmp_path), lab, field)
        assert each_in_its_thread([('first', 'small'), ('the_second', 'large')], work) == [
            (True, True, True, 5, 5, 'small', 'small', 'small'),
            (True, True, True, 10, 10, 'large', 'large', 'large')]

    @pytest.mark.parametrize('decoder', sorted(DECODERS))
    def test_the_same_lab_twice_keeps_on_each_class_what_its_own_flavor_says(self, decoder, tmp_path):
        def work(lab, field, size):
            return seen(DECODERS[decoder](data_of(lab, field, len(size), size), tmp_path), lab, field)
        assert each_in_its_thread([('same', 'small'), ('same', 'large'), ('same', 'medium')], work) == [
            (True, True, True, 5, 5, 'small', 'small', 'small'),
            (True, True, True, 5, 5, 'large', 'large', 'large'),
            (True, True, True, 6, 6, 'medium', 'medium', 'medium')]

    def test_the_classes_are_those_the_decorator_returned(self):
        """A dataclass with slots is registered twice, the class of the class statement and the
        one the decorator makes of it: the second one is the class of the lab."""
        def work(lab, field, size):
            decoded = Data0.from_json(data_of(lab, field, 1, size).to_json())
            return (hasattr(decoded, '__slots__') and type(decoded).__slots__ == ('inner', field),
                    type(decoded) is lab.Data)
        assert each_in_its_thread([('one', 'small'), ('two', 'small')], work) == [(True, True), (True, True)]

    def test_a_thread_that_imports_again_reads_its_last_lab(self):
        def work():
            import_lab('before')
            lab = import_lab('after')
            return seen(Data0.from_json(data_of(lab, 'after', 2, 'large').to_json()), lab, 'after')
        assert in_a_thread(work) == (True, True, True, 2, 2, 'large', 'large', 'large')

    def test_a_thread_keeps_its_lab_when_others_import_one_after(self):
        """The main thread too: `eval-exam` imports there the lab of a project it has evaluated,
        for its records, while the other projects are being evaluated."""
        imported, go, outcome = threading.Event(), threading.Event(), []

        def work():
            lab = import_lab('of_a_thread')
            imported.set()
            assert go.wait(20)
            outcome.append(seen(Data0.from_json(data_of(lab, 'of_a_thread', 2, 'large').to_json()),
                                lab, 'of_a_thread'))
        thread = threading.Thread(target=work)
        thread.start()
        assert imported.wait(20)
        import_lab('of_the_main_thread')
        in_a_thread(import_lab, 'of_a_third_thread')
        go.set()
        thread.join(20)
        assert outcome == [(True, True, True, 2, 2, 'large', 'large', 'large')]

    def test_the_main_thread_reads_the_last_one_registered(self):
        """As always: also when it registered classes itself under those keys before."""
        import_lab('of_the_main_thread')
        (theirs,) = each_in_its_thread([('of_a_thread', 'small')], lambda lab, field, size: lab)
        decoded = Data0.from_json(data_of(theirs, 'of_a_thread', 3, 'large').to_json())
        assert seen(decoded, theirs, 'of_a_thread') == (True, True, True, 3, 3, 'large', 'large', 'large')
        mine = import_lab('of_the_main_thread_again')
        decoded = Data0.unpack(data_of(mine, 'of_the_main_thread_again', 4, 'small').pack())
        assert seen(decoded, mine, 'of_the_main_thread_again') == (True, True, True, 4, 4, 'small', 'small', 'small')

    def test_a_thread_that_imported_no_lab_reads_the_last_one_registered(self):
        def decode(lab, field):
            return seen(Data0.from_json(data_of(lab, field, 7, 'large').to_json()), lab, field)
        mine = import_lab('of_the_main_thread')
        assert in_a_thread(decode, mine, 'of_the_main_thread') == (True, True, True, 7, 7, 'large', 'large', 'large')
        (theirs,) = each_in_its_thread([('of_a_thread', 'small')], lambda lab, field, size: lab)
        assert in_a_thread(decode, theirs, 'of_a_thread') == (True, True, True, 7, 7, 'large', 'large', 'large')

    def test_a_thread_reads_what_it_did_not_register_in_the_tables_of_the_process(self):
        """Its own lab for the keys of a lab, and for the others (a class of a library, of the
        main thread) the one class there is."""
        def work(lab, field, size):
            own = Data0.from_json(data_of(lab, field, 1, size).to_json())
            nested = NestedData.generate()
            object.__setattr__(nested, 'flavor', SimpleFlavor(level=3, name='x'))
            other = Data0.from_json(nested.to_json())
            return (type(own) is lab.Data, type(other) is NestedData, type(other.inner) is SimpleData,
                    type(other.flavor) is SimpleFlavor)
        assert each_in_its_thread([('one', 'small'), ('two', 'small')], work) == [(True, True, True, True)] * 2

    def test_the_tables_of_the_process_hold_the_last_class_whatever_thread_made_it(self):
        mine = import_lab('of_the_main_thread')
        assert (Data0._registry[DATA_KEY], Data0._registry[INNER_KEY], Flavor0._registry[FLAVOR_KEY]) == (
            mine.Data, mine.Inner, mine.Flavor)
        theirs = in_a_thread(import_lab, 'of_a_thread')
        assert (Data0._registry[DATA_KEY], Data0._registry[INNER_KEY], Flavor0._registry[FLAVOR_KEY]) == (
            theirs.Data, theirs.Inner, theirs.Flavor)
        assert FLAVOR_KEY not in Data0._registry and DATA_KEY not in Flavor0._registry

    @pytest.mark.parametrize('thread', [False, True], ids=['the main thread', 'a thread with a lab'])
    def test_a_type_nobody_registered(self, thread, tmp_path):
        """What each decoder raised before, in a thread as in the main one."""
        def raised(call) -> tuple:
            try:
                call()
            except Exception as e:      # noqa: B902  (the kind and the text are compared)
                return type(e), str(e)
            return None

        def work():
            lab = import_lab('known') if thread else None
            unknown = {'__type__': 'nowhere.Data', 'data': {}}
            path = tmp_path / 'unknown.json'
            path.write_text(json.dumps(unknown))
            nested = {'__type__': SimpleData._type_key, 'data': {'value': unknown}}
            flavored = {'__type__': SimpleData._type_key,
                        'data': {'flavor': {'__flavor_type__': 'nowhere.Flavor', 'data': {}}}}
            return (raised(lambda: Data0.from_json(json.dumps(unknown))),
                    raised(lambda: Data0.load_from_json_file(path)),
                    raised(lambda: Data0.unpack(msgpack.packb(unknown, use_bin_type=True))),
                    raised(lambda: Data0.from_json(json.dumps(nested))),
                    raised(lambda: Data0.from_json(json.dumps(flavored))),
                    lab is None or type(Data0.from_json(data_of(lab, 'known', 1, 'small').to_json())) is lab.Data)
        assert (in_a_thread(work) if thread else work()) == (
            (KeyError, "'nowhere.Data'"), (KeyError, "'nowhere.Data'"),
            (ValueError, "unknown Data0 type: 'nowhere.Data'"), (ValueError, "unknown Data0 type: 'nowhere.Data'"),
            (ValueError, "unknown Flavor0 type: 'nowhere.Flavor'"), True)
