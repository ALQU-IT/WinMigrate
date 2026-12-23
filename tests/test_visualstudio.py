"""Which parts of Visual Studio a new machine should ask for again."""

from __future__ import annotations

import json
from pathlib import Path

from winmigrate.platform_win import Environment
from winmigrate.scan import visualstudio
from winmigrate.scan.software import SoftwareInventory
from winmigrate.util.process import CommandResult

COMMUNITY = "Microsoft.VisualStudio.2022.Community"
ENV = Environment.fixture(Path("/tmp/p"), {})


def instance(product="Community", year="2022", prerelease=False, packages=None) -> dict:
    return {
        "displayName": f"Visual Studio {product} {year}",
        "productId": f"Microsoft.VisualStudio.Product.{product}",
        "isPrerelease": prerelease,
        "catalog": {"productLineVersion": year},
        "packages": packages if packages is not None else [
            {"id": "Microsoft.VisualStudio.Workload.NativeDesktop", "type": "Workload"},
            {"id": "Microsoft.VisualStudio.Component.Git", "type": "Component"},
            {"id": "Microsoft.VisualStudio.Component.Git", "type": "Component"},
            {"id": "Microsoft.VisualCpp.Redist.14", "type": "Exe"},
            {"id": f"Microsoft.VisualStudio.Product.{product}", "type": "Product"},
        ],
    }


def test_the_chosen_parts_are_recorded_and_what_comes_along_is_not():
    (found,) = visualstudio.parse(json.dumps([instance()]), ["Git.Git", COMMUNITY])

    assert found["components"] == [
        "Microsoft.VisualStudio.Component.Git",
        "Microsoft.VisualStudio.Workload.NativeDesktop",
    ]
    assert found["winget_id"] == COMMUNITY
    assert SoftwareInventory(visual_studio=[found]).to_json()["visual_studio"] == [found]


def test_the_parts_of_one_edition_are_never_matched_to_another():
    pick = visualstudio.winget_id
    product = "Microsoft.VisualStudio.Product.Community"
    preview = COMMUNITY + ".Preview"

    assert pick(product, "2022", False, ["Microsoft.VisualStudio.2022.BuildTools"]) is None
    assert pick(product, "2019", False, [COMMUNITY]) is None
    assert pick(product, "2022", False, [preview, COMMUNITY]) == COMMUNITY
    assert pick(product, "2022", True, [preview, COMMUNITY]) == preview
    assert pick(product, "2022", False,
                ["Microsoft.VisualStudio.Community", COMMUNITY]) == COMMUNITY
    assert pick("Microsoft.VisualStudio.Product.Ssms", "21", False, [COMMUNITY]) is None


def test_visual_studio_2026_calls_itself_18_and_is_still_found():
    """As GitHub's Windows machine reports it. winget's ids stopped naming the
    year with this one, so a 2022 must not be taken for it."""
    unnamed = "Microsoft.VisualStudio.Community"
    new = instance(year="18") | {"displayName": "Visual Studio Community 2026"}
    old = instance(year="2022")

    found = visualstudio.parse(json.dumps([new, old]), [unnamed])
    assert [(one["year"], one["winget_id"]) for one in found] == [("2026", unnamed), ("2022", None)]


def test_a_machine_without_visual_studio_is_not_a_problem():
    missing = lambda command: CommandResult(command, None, error=f"{command[0]} not found")  # noqa: E731
    assert visualstudio.scan(ENV, [], runner=missing) == ([], None)


def test_an_answer_that_cannot_be_read_is_said_rather_than_raised():
    def saying(**result):
        return lambda command: CommandResult(command, **result)

    assert visualstudio.scan(ENV, [], runner=saying(returncode=1, stderr="broken"))[1]
    assert visualstudio.scan(ENV, [], runner=saying(returncode=0, stdout="not json"))[1]
    for odd in ("", "{}", "[1]", '[{"productId": 3, "packages": 4, "catalog": 5}]'):
        assert visualstudio.scan(ENV, [], runner=saying(returncode=0, stdout=odd)) == ([], None)
