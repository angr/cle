from __future__ import annotations

import os

import cle

TEST_BASE = os.path.join(os.path.dirname(os.path.realpath(__file__)), "../../binaries/tests")


def test_note_section_of_relocatable_object_does_not_hide_text():
    ld = cle.Loader(os.path.join(TEST_BASE, "armel", "btrfs.ko"), auto_load_libs=False)
    obj = ld.main_object
    note = obj.sections_map[".note.gnu.build-id"]
    text = obj.sections_map[".text"]
    # The note section does not get any space, so .text starts at the same address
    assert note.vaddr == text.vaddr
    assert not note.occupies_memory
    assert obj.sections.find_region_containing(text.vaddr) is text
    assert obj.sections.find_region_containing(text.vaddr + text.memsize // 2) is text


if __name__ == "__main__":
    test_note_section_of_relocatable_object_does_not_hide_text()
