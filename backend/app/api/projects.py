"""API routes for project listings and management.

Implements Blueprint Section 8.1 (Projects API contracts) and Section 12
(Threat Mitigation T4: Tenant Isolation).
- GET /projects: List projects owned by the authenticated user with filters & pagination (200 OK)
- GET /projects/{project_id}: Get project details and configuration settings (200 OK)
- POST /projects: Create a new manual project for the authenticated user (201 Created)
- PATCH /projects/{project_id}: Update supported fields of an existing project (200 OK)
- DELETE /projects/{project_id}: Soft-delete an existing project (204 No Content)
"""

from __future__ import annotations

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status

from app.api.deps import (
    CurrentUser,
    DbSession,
    require_user_rate_limit,
    verify_project_access,
)
from app.api.github import GitHubClientDep, _raise_upstream_http
from app.db.models.project import Project
from app.schemas.github import GitHubPullRequestListResponse
from app.schemas.project import (
    ManualProjectCreateRequest,
    PaginatedProjectsResponse,
    ProjectDetailResponse,
    ProjectKind,
    ProjectListItem,
    ProjectStatus,
    ProjectUpdateRequest,
)
from app.services.github_service import (
    GitHubInstallationConflictError,
    GitHubIntegrationError,
    GitHubRepoNotFoundError,
    GitHubUpstreamError,
    list_project_pull_requests,
)
from app.services.project_service import (
    ProjectConflictError,
    ProjectServiceError,
    ProjectValidationError,
    create_manual_project,
    get_latest_scan_for_project,
    get_latest_scans_for_projects,
    list_projects,
    soft_delete_project,
    update_project,
)

router = APIRouter(tags=["projects"], dependencies=[Depends(require_user_rate_limit("api"))])


@router.get(
    "/projects",
    response_model=PaginatedProjectsResponse,
    status_code=status.HTTP_200_OK,
    summary="List projects",
    description="Retrieve paginated projects owned by the authenticated user with filters and deterministic ordering.",
)
def list_projects_endpoint(
    session: DbSession,
    user: CurrentUser,
    kind: Annotated[
        list[ProjectKind] | None,
        Query(description="Filter by project kind ('github', 'manual')."),
    ] = None,
    status_filter: Annotated[
        list[ProjectStatus] | None,
        Query(
            alias="status",
            description="Filter by project status ('active', 'access_lost', 'archived').",
        ),
    ] = None,
    limit: Annotated[
        int,
        Query(
            ge=1,
            le=100,
            description="Maximum number of projects to return per page.",
        ),
    ] = 20,
    offset: Annotated[
        int,
        Query(
            ge=0,
            description="Number of projects to skip for pagination.",
        ),
    ] = 0,
) -> PaginatedProjectsResponse:
    """List all projects belonging to the authenticated user."""
    items, total = list_projects(
        session,
        user_id=user.id,
        kind=kind,
        status=status_filter,
        limit=limit,
        offset=offset,
    )

    latest_scans = get_latest_scans_for_projects(
        session,
        project_ids=[p.id for p in items],
    )

    return PaginatedProjectsResponse(
        items=[ProjectListItem.from_orm_model(p, last_scan=latest_scans.get(p.id)) for p in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/projects/{project_id}",
    response_model=ProjectDetailResponse,
    status_code=status.HTTP_200_OK,
    summary="Get project details",
    description="Retrieve full project details and settings for a project owned by the authenticated user.",
)
def get_project_endpoint(
    project: Annotated[Project, Depends(verify_project_access)],
    session: DbSession,
) -> ProjectDetailResponse:
    """Retrieve full project details by ID for the authenticated owner."""
    last_scan = get_latest_scan_for_project(session, project_id=project.id)
    return ProjectDetailResponse.from_orm_model(project, last_scan=last_scan)


@router.post(
    "/projects",
    response_model=ProjectDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create manual project",
    description="Create a new manual project owned by the authenticated user.",
)
def create_project_endpoint(
    body: ManualProjectCreateRequest,
    session: DbSession,
    user: CurrentUser,
) -> ProjectDetailResponse:
    """Create a manual project for the authenticated user."""
    try:
        project = create_manual_project(
            session,
            user_id=user.id,
            name=body.name,
            default_branch=body.default_branch,
            settings=body.settings,
        )
    except ProjectConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except ProjectValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    except ProjectServiceError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An internal error occurred while creating the project.",
        ) from exc

    return ProjectDetailResponse.from_orm_model(project)


@router.patch(
    "/projects/{project_id}",
    response_model=ProjectDetailResponse,
    status_code=status.HTTP_200_OK,
    summary="Update project",
    description="Update supported fields of an existing project owned by the authenticated user.",
)
def update_project_endpoint(
    project: Annotated[Project, Depends(verify_project_access)],
    body: ProjectUpdateRequest,
    session: DbSession,
) -> ProjectDetailResponse:
    """Update supported fields of an existing project for the authenticated owner."""
    try:
        updated = update_project(
            session,
            project=project,
            name=body.name,
            default_branch=body.default_branch,
            settings=body.settings,
            fields_set=body.model_fields_set,
        )
    except ProjectConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except ProjectValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    except ProjectServiceError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An internal error occurred while updating the project.",
        ) from exc

    last_scan = get_latest_scan_for_project(session, project_id=updated.id)
    return ProjectDetailResponse.from_orm_model(updated, last_scan=last_scan)


@router.delete(
    "/projects/{project_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
    summary="Delete project",
    description="Soft-delete a project owned by the authenticated user.",
)
def delete_project_endpoint(
    project: Annotated[Project, Depends(verify_project_access)],
    session: DbSession,
) -> Response:
    """Soft-delete an existing project for the authenticated owner."""
    try:
        soft_delete_project(session, project=project)
    except ProjectServiceError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An internal error occurred while deleting the project.",
        ) from exc

    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/projects/{project_id}/pulls",
    response_model=GitHubPullRequestListResponse,
    status_code=status.HTTP_200_OK,
    summary="List project pull requests",
    description="List pull requests for a connected GitHub project owned by the authenticated user.",
)
def list_project_pulls_endpoint(
    project_id: uuid.UUID,
    session: DbSession,
    user: CurrentUser,
    github_client: GitHubClientDep,
    state: Annotated[
        Literal["open", "closed", "all"],
        Query(description="Filter pull requests by state ('open', 'closed', 'all')."),
    ] = "open",
    page: Annotated[int, Query(ge=1, description="GitHub API page number.")] = 1,
    per_page: Annotated[int, Query(ge=1, le=100, description="Items per page.")] = 30,
) -> GitHubPullRequestListResponse:
    """List pull requests for an owned GitHub-connected project."""
    verify_project_access(project_id, user, session)

    try:
        items = list_project_pull_requests(
            session,
            github_client=github_client,
            project_id=project_id,
            user_id=user.id,
            state=state,
            page=page,
            per_page=per_page,
        )
    except GitHubRepoNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except GitHubInstallationConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except GitHubUpstreamError as exc:
        _raise_upstream_http(exc)
    except GitHubIntegrationError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to list repository pull requests.",
        ) from exc

    return GitHubPullRequestListResponse(
        project_id=project_id,
        items=items,
        state=state,
        page=page,
        per_page=per_page,
    )
