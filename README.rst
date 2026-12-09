Discourse Auth for Pretix
=========================

This repository contains the ``ansible-pretix-discourse-auth`` Pretix plugin, a
Discourse authentication backend for Pretix. The plugin is distributed as a
standalone Python package and is installed on the Pretix host:

.. code-block:: console

   uv pip install ansible-pretix-discourse-auth

For the current access policy, configuration, workflows, and deployment
requirements, see the `canonical technical specification`_. The specification
is maintained with the Ansible Meetup documentation so that the plugin and
operational guidance have one source of truth.

.. _canonical technical specification: https://docs.ansible.com/projects/meetup/en/latest/reference/pretix-discourse-auth-specification.html

Source code and issue tracking are available in the
`GitHub repository <https://github.com/ansible-community/meetup-pretix-discourse-auth>`_.

Development and testing
-----------------------

Local Pretix development, plugin testing and packaging, and Meetup provisioning
instructions are maintained in the `Community Team contributing guides`_.

.. _Community Team contributing guides: https://docs.ansible.com/projects/meetup/en/latest/community-team/contributing/index.html

License
-------

Copyright 2026 gundalow

Released under the terms of the Apache License 2.0.
