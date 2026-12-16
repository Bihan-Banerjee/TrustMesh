"""Infrastructure as code: find escalation paths before they are deployed.

Readers for Terraform plans (:mod:`trustmesh.iac.terraform`) and CloudFormation
templates (:mod:`trustmesh.iac.cloudformation`) produce an
:class:`~trustmesh.iac.model.IacModel`, which becomes a normal environment, merged
over a live snapshot when one is given.
"""

from trustmesh.iac.cloudformation import read_cloudformation
from trustmesh.iac.model import IacError, IacModel
from trustmesh.iac.terraform import read_terraform_plan

__all__ = ["IacError", "IacModel", "read_cloudformation", "read_terraform_plan"]
