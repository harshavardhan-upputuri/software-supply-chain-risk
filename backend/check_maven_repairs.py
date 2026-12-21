"""Offline regression suite for the existing four-layer pipeline."""
import os
import sys
if __name__ == '__main__':
    os.environ.update(USE_SQLITE='1', DJANGO_SETTINGS_MODULE='config.settings',
                      PYTEST_DISABLE_PLUGIN_AUTOLOAD='1', PYTEST_ADDOPTS='',
                      REACHABILITY_ALLOW_MAVEN_DOWNLOAD='0')
    import django
    import pytest
    django.setup()
    from django.db import connection
    from django.core.management import call_command
    if connection.vendor != 'sqlite' or connection.settings_dict['NAME'] != ':memory:':
        sys.exit('Requires in-memory SQLite')
    call_command('migrate',verbosity=0)
    suites = ['maven_repairs','dependency_graph_backend','vulnerability_phase1',
              'reachability_path_solver','vulnerability_sink_extractor','run_reachability_csv_command']
    sys.exit(pytest.main(['-q','-rs','--tb=short',*[f'tests/test_{s}.py' for s in suites]]))
