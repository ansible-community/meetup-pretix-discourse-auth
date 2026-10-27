Discourse Auth for Pretix
=========================

This repository contains the ``pretix-discourse-auth`` Pretix plugin, a
Discourse authentication backend for Pretix. The plugin is distributed as a
standalone Python package and is installed on the Pretix host:

.. code-block:: console

   pip install pretix-discourse-auth

For the current access policy, configuration, workflows, and deployment
requirements, see the `canonical technical specification`_. The specification
is maintained with the Ansible Meetup documentation so that the plugin and
operational guidance have one source of truth.

.. _canonical technical specification: https://docs.ansible.com/projects/meetup/en/latest/reference/pretix-discourse-auth-specification.html

Source code and issue tracking are available in the
`GitHub repository <https://github.com/ansible-community/meetup-pretix-discourse-auth>`_.

Development and testing
-----------------------

The test environment uses the Python version in ``.python-version`` and the
locked dependencies in ``uv.lock``. Set it up and run the CI coverage suite with
``uv``:

.. code-block:: console

   uv sync --locked --group dev
   uv run pytest --cov=pretix_discourse_auth.backend --cov=pretix_discourse_auth.views --cov-report=term-missing --cov-fail-under=60 tests

Run the lint and formatting checks with:

.. code-block:: console

   uv run ruff check pretix_discourse_auth tests
   uv run ruff format --check pretix_discourse_auth tests
   uv run isort --check-only pretix_discourse_auth tests
   uv run flake8 pretix_discourse_auth tests
   uv run black --check pretix_discourse_auth tests

License
-------

Copyright 2026 gundalow

Released under the terms of the Apache License 2.0.
