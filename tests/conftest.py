"""Shared fixtures."""

import pytest

from brain import datagen, train


@pytest.fixture(scope="session")
def trained(tmp_path_factory):
    """A small, fast-trained model folder and its report (built once per test run)."""
    folder = tmp_path_factory.mktemp("model")
    data = folder / "dataset.csv"
    datagen.write_csv(datagen.generate(seed=3, scale=0.25), data)
    report = train.train(data, folder / "models", seed=3, fast=True)
    return folder / "models", report
