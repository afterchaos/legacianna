from typing import Annotated, Literal

import discord
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator, model_validator

from .settings import snowflake

Snowflake = Annotated[str, Field(pattern=r'^[1-9][0-9]{0,19}$'), AfterValidator(snowflake)]
Bits = Annotated[str, Field(pattern=r'^[0-9]{1,20}$')]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)


class RoleFields(StrictModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    permissions: Bits | None = None
    color: int | None = Field(default=None, ge=0, le=0xFFFFFF)
    hoist: bool | None = None
    mentionable: bool | None = None

    @field_validator('permissions')
    @classmethod
    def known_bits(cls, value):
        if value is not None and int(value) & ~discord.Permissions.all().value:
            raise ValueError('Unknown permission bits')
        return value


class ChannelFields(StrictModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    type: Literal[0, 2, 4, 5, 13, 15, 16] | None = None
    topic: str | None = Field(default=None, max_length=4096)
    parent_id: Snowflake | None = None
    nsfw: bool | None = None
    rate_limit_per_user: int | None = Field(default=None, ge=0, le=21600)
    bitrate: int | None = Field(default=None, ge=8000, le=384000)
    user_limit: int | None = Field(default=None, ge=0, le=99)
    rtc_region: str | None = Field(default=None, max_length=100)


class OverwriteFields(StrictModel):
    id: Snowflake
    type: Literal[0, 1]
    allow: Bits = '0'
    deny: Bits = '0'

    @model_validator(mode='after')
    def valid_bits(self):
        if int(self.allow) & int(self.deny):
            raise ValueError('The same permission cannot be both allowed and denied')
        if (int(self.allow) | int(self.deny)) & ~discord.Permissions.all().value:
            raise ValueError('Unknown permission bits')
        return self


class Position(StrictModel):
    id: Snowflake
    position: int = Field(ge=0, le=10000)


class Change(StrictModel):
    operation: Literal['create_role', 'edit_role', 'delete_role', 'reorder_roles',
                       'create_channel', 'edit_channel', 'delete_channel', 'reorder_channels',
                       'set_overwrite', 'delete_overwrite']
    target_id: Snowflake | None = None
    fields: dict = Field(default_factory=dict)
    positions: list[Position] = Field(default_factory=list, max_length=250)
    reason: str = Field(min_length=1, max_length=300)

    @model_validator(mode='after')
    def validate_operation(self):
        if self.target_id:
            snowflake(self.target_id)
        op = self.operation
        if op.startswith('reorder_'):
            if not self.positions or self.fields or self.target_id:
                raise ValueError('Reordering requires only positions and a reason')
            if len({p.id for p in self.positions}) != len(self.positions):
                raise ValueError('Duplicate position target')
        else:
            if self.positions:
                raise ValueError('Positions are only accepted for reordering')
            if op.startswith('create_'):
                if self.target_id or not self.fields.get('name'):
                    raise ValueError('Creation requires a name and no target_id')
            elif not self.target_id:
                raise ValueError('target_id is required')
            if op in ('set_overwrite', 'delete_overwrite'):
                model = OverwriteFields.model_validate(self.fields)
                self.fields = model.model_dump()
            elif op.startswith('delete_'):
                if self.fields:
                    raise ValueError('Deletion accepts no fields')
            else:
                model = (RoleFields if op.endswith('role') else ChannelFields).model_validate(self.fields)
                self.fields = model.model_dump(exclude_unset=True)
                if not self.fields:
                    raise ValueError('At least one field is required')
                if any(value is None for key, value in self.fields.items() if key not in ('parent_id', 'topic', 'rtc_region')):
                    raise ValueError('This field cannot be null')
                if op == 'edit_channel' and 'type' in self.fields:
                    raise ValueError('Changing channel type is not supported')
        return self
